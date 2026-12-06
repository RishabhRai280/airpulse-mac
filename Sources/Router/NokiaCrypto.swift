import CommonCrypto
import Foundation
import Security

enum NokiaCryptoError: LocalizedError {
    case randomGenerationFailed
    case invalidPublicKey
    case rsaEncryptionFailed(String)
    case aesFailed(CCCryptorStatus)

    var errorDescription: String? {
        switch self {
        case .randomGenerationFailed:
            return "Could not generate random encryption keys."
        case .invalidPublicKey:
            return "Router public key format could not be parsed."
        case .rsaEncryptionFailed(let msg):
            return "RSA encryption failed: \(msg)"
        case .aesFailed(let status):
            return "AES operation failed (code \(status))."
        }
    }
}

enum NokiaCrypto {
    static func randomBytes(count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { buf in
            guard let base = buf.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else {
            throw NokiaCryptoError.randomGenerationFailed
        }
        return data
    }

    /// Matches router's crypto_page.base64url_escape: '+' -> '-', '/' -> '_', '=' -> '.'
    static func base64URLEscape(_ base64: String) -> String {
        base64
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: ".")
    }

    /// Matches sjcl.codec.base64url.fromBits: '+' -> '-', '/' -> '_', '=' stripped
    static func base64URLNoPad(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func encodeURIComponent(_ value: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_.!~*'()"))
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }

    static func formEncode(_ pairs: [(String, String)]) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_.~"))
        return pairs.map { key, value in
            let k = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
            let v = (value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value)
                .replacingOccurrences(of: "%20", with: "+")
            return "\(k)=\(v)"
        }.joined(separator: "&")
    }

    static func aes128CBCEncrypt(plaintext: Data, key: Data, iv: Data) throws -> Data {
        try cryptAES128CBC(operation: CCOperation(kCCEncrypt), input: plaintext, key: key, iv: iv)
    }

    static func aes128CBCDecrypt(ciphertext: Data, key: Data, iv: Data) throws -> Data {
        try cryptAES128CBC(operation: CCOperation(kCCDecrypt), input: ciphertext, key: key, iv: iv)
    }

    static func decryptRouterString(_ base64Ciphertext: String, decKey: Data, decIV: Data) -> String? {
        let trimmed = base64Ciphertext.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let cipherData = Data(base64Encoded: trimmed) else {
            return nil
        }
        guard let plainData = try? aes128CBCDecrypt(ciphertext: cipherData, key: decKey, iv: decIV) else {
            return nil
        }
        return String(data: plainData, encoding: .utf8)
    }

    static func encryptPostData(pemPublicKey: String, plaintext: String) throws -> String {
        let aesKey = try randomBytes(count: 16)
        let iv = try randomBytes(count: 16)
        let ct = try aes128CBCEncrypt(plaintext: Data(plaintext.utf8), key: aesKey, iv: iv)
        let aesInfo = "\(aesKey.base64EncodedString()) \(iv.base64EncodedString())"
        let ckRaw = try rsaEncryptPKCS1(plaintext: Data(aesInfo.utf8), pemPublicKey: pemPublicKey)
        let ckEscaped = base64URLEscape(ckRaw.base64EncodedString())
        return "encrypted=1&ct=\(base64URLNoPad(ct))&ck=\(ckEscaped)"
    }

    static func rsaEncryptPKCS1(plaintext: Data, pemPublicKey: String) throws -> Data {
        let secKey = try makeRSAPublicKey(fromPEM: pemPublicKey)
        var cfError: Unmanaged<CFError>?
        guard let encrypted = SecKeyCreateEncryptedData(
            secKey,
            .rsaEncryptionPKCS1,
            plaintext as CFData,
            &cfError
        ) as Data? else {
            let msg = cfError?.takeRetainedValue().localizedDescription ?? "Unknown SecKey error"
            throw NokiaCryptoError.rsaEncryptionFailed(msg)
        }
        return encrypted
    }

    static func makeRSAPublicKey(fromPEM pem: String) throws -> SecKey {
        let cleaned = pem
            .replacingOccurrences(of: "\\\r\n", with: "\n")
            .replacingOccurrences(of: "\\\n", with: "\n")
            .replacingOccurrences(of: "-----BEGIN PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----END PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----BEGIN RSA PUBLIC KEY-----", with: "")
            .replacingOccurrences(of: "-----END RSA PUBLIC KEY-----", with: "")
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()

        guard let derData = Data(base64Encoded: cleaned), !derData.isEmpty else {
            throw NokiaCryptoError.invalidPublicKey
        }

        let pkcs1Data = unwrapSPKIToPKCS1(derData) ?? derData

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]

        var cfError: Unmanaged<CFError>?
        if let key = SecKeyCreateWithData(pkcs1Data as CFData, attributes as CFDictionary, &cfError) {
            return key
        }
        // Fallback: try original DER in case SecKey accepts it directly
        cfError = nil
        if let key = SecKeyCreateWithData(derData as CFData, attributes as CFDictionary, &cfError) {
            return key
        }
        throw NokiaCryptoError.invalidPublicKey
    }

    /// Unwraps an X.509 SubjectPublicKeyInfo (SPKI) RSA key to raw PKCS#1 RSAPublicKey bytes.
    static func unwrapSPKIToPKCS1(_ der: Data) -> Data? {
        let bytes = [UInt8](der)
        var idx = 0

        guard let outer = readTLV(bytes, index: &idx), outer.tag == 0x30 else { return nil }
        var innerIdx = outer.valueStart

        guard let first = readTLV(bytes, index: &innerIdx) else { return nil }
        if first.tag == 0x02 {
            // Already PKCS#1 (starts with INTEGER modulus)
            return der
        }
        guard first.tag == 0x30 else { return nil } // AlgorithmIdentifier SEQUENCE

        guard let bitString = readTLV(bytes, index: &innerIdx), bitString.tag == 0x03 else {
            return nil
        }
        guard bitString.valueLength > 1 else { return nil }
        // First byte of BIT STRING is unused bits count (0x00)
        let start = bitString.valueStart + 1
        let end = bitString.valueStart + bitString.valueLength
        guard end <= bytes.count else { return nil }
        return Data(bytes[start..<end])
    }

    private struct DERHeader {
        let tag: UInt8
        let valueStart: Int
        let valueLength: Int
    }

    private static func readTLV(_ bytes: [UInt8], index: inout Int) -> DERHeader? {
        guard index < bytes.count else { return nil }
        let tag = bytes[index]
        index += 1
        guard index < bytes.count else { return nil }

        let lenByte = bytes[index]
        index += 1
        let length: Int
        if lenByte & 0x80 == 0 {
            length = Int(lenByte)
        } else {
            let count = Int(lenByte & 0x7F)
            guard count > 0, count <= 4, index + count <= bytes.count else { return nil }
            var val = 0
            for _ in 0..<count {
                val = (val << 8) | Int(bytes[index])
                index += 1
            }
            length = val
        }
        guard index + length <= bytes.count else { return nil }
        let start = index
        index += length
        return DERHeader(tag: tag, valueStart: start, valueLength: length)
    }

    private static func cryptAES128CBC(
        operation: CCOperation,
        input: Data,
        key: Data,
        iv: Data
    ) throws -> Data {
        guard key.count == kCCKeySizeAES128, iv.count == kCCBlockSizeAES128 else {
            throw NokiaCryptoError.aesFailed(CCCryptorStatus(kCCParamError))
        }
        let bufferSize = input.count + kCCBlockSizeAES128
        var output = Data(count: bufferSize)
        var outLength: size_t = 0

        let status: CCCryptorStatus = output.withUnsafeMutableBytes { outBuf in
            input.withUnsafeBytes { inBuf in
                key.withUnsafeBytes { keyBuf in
                    iv.withUnsafeBytes { ivBuf in
                        CCCrypt(
                            operation,
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyBuf.baseAddress,
                            kCCKeySizeAES128,
                            ivBuf.baseAddress,
                            inBuf.baseAddress,
                            input.count,
                            outBuf.baseAddress,
                            bufferSize,
                            &outLength
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess else {
            throw NokiaCryptoError.aesFailed(status)
        }
        output.removeSubrange(outLength..<output.count)
        return output
    }
}
