import Foundation

enum NokiaParserError: LocalizedError {
    case missingField(String)
    case invalidJSON(String)

    var errorDescription: String? {
        switch self {
        case .missingField(let name):
            return "Could not find '\(name)' in router response."
        case .invalidJSON(let name):
            return "Could not parse '\(name)' data from router."
        }
    }
}

enum NokiaParser {
    static func isLoginPage(_ html: String) -> Bool {
        if html.contains("var pubkey") && html.contains("var nonce") && html.contains("login.cgi") {
            return true
        }
        // Nokia G-140W-F returns a tiny JS redirect when session cookie expired or was invalidated
        if html.count < 1024 && (
            html.contains("window.location.replace('/')")
            || html.contains("top.location.href='/'")
            || html.contains("Bad request for invalid parameter")
        ) {
            return true
        }
        return false
    }

    static func extractLoginTokens(from html: String) throws -> (pubkey: String, nonce: String, token: String) {
        guard let pubkeyRaw = firstMatch(#"var\s+pubkey\s*=\s*'([\s\S]*?)';"#, in: html)
            ?? firstMatch(#"var\s+pubkey\s*=\s*"([\s\S]*?)";"#, in: html) else {
            throw NokiaParserError.missingField("pubkey")
        }
        let pubkey = pubkeyRaw
            .replacingOccurrences(of: "\\\r\n", with: "\n")
            .replacingOccurrences(of: "\\\n", with: "\n")

        guard let nonce = firstMatch(#"var\s+nonce\s*=\s*['"]([^'"]+)['"]\s*;"#, in: html) else {
            throw NokiaParserError.missingField("nonce")
        }
        guard let token = firstMatch(#"var\s+token\s*=\s*['"]([^'"]+)['"]\s*;"#, in: html) else {
            throw NokiaParserError.missingField("token")
        }
        return (pubkey, nonce, token)
    }

    static func extractPublicKey(from html: String) -> String? {
        guard let raw = firstMatch(#"var\s+pubkey\s*=\s*'([\s\S]*?)';"#, in: html)
            ?? firstMatch(#"var\s+pubkey\s*=\s*"([\s\S]*?)";"#, in: html) else {
            return nil
        }
        return raw
            .replacingOccurrences(of: "\\\r\n", with: "\n")
            .replacingOccurrences(of: "\\\n", with: "\n")
    }

    static func extractCSRFToken(from html: String) -> String? {
        let patterns = [
            #"csrf_token=([A-Za-z0-9+/=._-]+)"#,
            #"var\s+csrf_token\s*=\s*['"]([^'"]+)['"]"#,
            #"name=['"]csrf_token['"][^>]*value=['"]([^'"]+)['"]"#,
            #"var\s+token\s*=\s*['"]([^'"]+)['"]"#
        ]
        for pattern in patterns {
            if let match = firstMatch(pattern, in: html), !match.isEmpty {
                return match
            }
        }
        return nil
    }

    static func extractJSObject(named variableName: String, from html: String) throws -> [String: Any] {
        let raw = try extractBalancedJSBlock(named: variableName, from: html)
        guard let data = jsLiteralToJSONData(raw),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NokiaParserError.invalidJSON(variableName)
        }
        return obj
    }

    static func extractJSArray(named variableName: String, from html: String) throws -> [Any] {
        let raw = try extractBalancedJSBlock(named: variableName, from: html)
        guard let data = jsLiteralToJSONData(raw),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [Any] else {
            throw NokiaParserError.invalidJSON(variableName)
        }
        return arr
    }

    static func extractBalancedJSBlock(named variableName: String, from html: String) throws -> String {
        let escaped = NSRegularExpression.escapedPattern(for: variableName)
        let pattern = "(?:var\\s+)?\\b\(escaped)\\b\\s*=\\s*([{\\[])"
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: html, range: NSRange(html.startIndex..., in: html)),
              let braceRange = Range(match.range(at: 1), in: html) else {
            throw NokiaParserError.missingField(variableName)
        }

        let scalars = html.unicodeScalars
        var idx = braceRange.lowerBound
        var depth = 0
        var inSingleQuote = false
        var inDoubleQuote = false
        var escapedChar = false
        var inLineComment = false
        var inBlockComment = false

        while idx < scalars.endIndex {
            let ch = scalars[idx]
            let nextIdx = scalars.index(after: idx)

            if inLineComment {
                if ch == "\n" { inLineComment = false }
                idx = nextIdx
                continue
            }
            if inBlockComment {
                if ch == "*" && nextIdx < scalars.endIndex && scalars[nextIdx] == "/" {
                    inBlockComment = false
                    idx = scalars.index(after: nextIdx)
                    continue
                }
                idx = nextIdx
                continue
            }
            if inSingleQuote {
                if escapedChar {
                    escapedChar = false
                } else if ch == "\\" {
                    escapedChar = true
                } else if ch == "'" {
                    inSingleQuote = false
                }
                idx = nextIdx
                continue
            }
            if inDoubleQuote {
                if escapedChar {
                    escapedChar = false
                } else if ch == "\\" {
                    escapedChar = true
                } else if ch == "\"" {
                    inDoubleQuote = false
                }
                idx = nextIdx
                continue
            }

            if ch == "/" && nextIdx < scalars.endIndex {
                let next = scalars[nextIdx]
                if next == "/" {
                    inLineComment = true
                    idx = scalars.index(after: nextIdx)
                    continue
                } else if next == "*" {
                    inBlockComment = true
                    idx = scalars.index(after: nextIdx)
                    continue
                }
            }

            if ch == "'" {
                inSingleQuote = true
            } else if ch == "\"" {
                inDoubleQuote = true
            } else if ch == "{" || ch == "[" {
                depth += 1
            } else if ch == "}" || ch == "]" {
                depth -= 1
                if depth == 0 {
                    return String(scalars[braceRange.lowerBound...idx])
                }
            }
            idx = nextIdx
        }

        throw NokiaParserError.invalidJSON(variableName)
    }

    /// Converts JavaScript object/array literal syntax (single quotes, unquoted keys, numeric keys,
    /// trailing commas, line continuations, undefined) into valid UTF-8 JSON Data.
    static func jsLiteralToJSONData(_ js: String) -> Data? {
        let chars = Array(js.unicodeScalars)
        let n = chars.count
        var out = ""
        out.reserveCapacity(js.count + 64)

        var i = 0
        var lastSigWasComma = false

        func skipCommentsAndSpace(from start: Int) -> Int {
            var k = start
            while k < n {
                let c = chars[k]
                if c == " " || c == "\t" || c == "\n" || c == "\r" {
                    k += 1
                } else if c == "/" && k + 1 < n && chars[k + 1] == "/" {
                    k += 2
                    while k < n && chars[k] != "\n" { k += 1 }
                } else if c == "/" && k + 1 < n && chars[k + 1] == "*" {
                    k += 2
                    while k + 1 < n && !(chars[k] == "*" && chars[k + 1] == "/") { k += 1 }
                    k = min(k + 2, n)
                } else {
                    break
                }
            }
            return k
        }

        func stripTrailingCommaIfNeeded() {
            guard lastSigWasComma else { return }
            while let last = out.last, last.isWhitespace {
                out.removeLast()
            }
            if out.last == "," {
                out.removeLast()
            }
            lastSigWasComma = false
        }

        func appendEscapedScalar(_ s: UnicodeScalar, into target: inout String) {
            switch s.value {
            case 0x22: target.append("\\\"")
            case 0x5C: target.append("\\\\")
            case 0x08: target.append("\\b")
            case 0x0C: target.append("\\f")
            case 0x0A: target.append("\\n")
            case 0x0D: target.append("\\r")
            case 0x09: target.append("\\t")
            case 0x00..<0x20:
                target.append(String(format: "\\u%04x", s.value))
            default:
                target.unicodeScalars.append(s)
            }
        }

        while i < n {
            let c = chars[i]

            if c == " " || c == "\t" || c == "\n" || c == "\r" {
                out.unicodeScalars.append(c)
                i += 1
                continue
            }

            if c == "/" && i + 1 < n {
                if chars[i + 1] == "/" {
                    i += 2
                    while i < n && chars[i] != "\n" { i += 1 }
                    continue
                } else if chars[i + 1] == "*" {
                    i += 2
                    while i + 1 < n && !(chars[i] == "*" && chars[i + 1] == "/") { i += 1 }
                    i = min(i + 2, n)
                    continue
                }
            }

            if c == "\"" || c == "'" {
                let quote = c
                out.append("\"")
                i += 1
                while i < n {
                    let sc = chars[i]
                    if sc == quote {
                        i += 1
                        break
                    } else if sc == "\\" {
                        i += 1
                        if i >= n { break }
                        let esc = chars[i]
                        if esc == "\r" {
                            // JS string line continuation
                            if i + 1 < n && chars[i + 1] == "\n" { i += 1 }
                            i += 1
                            continue
                        } else if esc == "\n" {
                            i += 1
                            continue
                        } else if esc == "'" {
                            out.append("'")
                        } else if esc == "\"" {
                            out.append("\\\"")
                        } else if esc == "\\" || esc == "/" || esc == "b" || esc == "f" || esc == "n" || esc == "r" || esc == "t" || esc == "u" {
                            out.append("\\")
                            out.unicodeScalars.append(esc)
                        } else if esc == "x", i + 2 < n {
                            let hex = String([chars[i + 1], chars[i + 2]].map(Character.init))
                            out.append("\\u00\(hex)")
                            i += 2
                        } else {
                            out.unicodeScalars.append(esc)
                        }
                        i += 1
                    } else {
                        appendEscapedScalar(sc, into: &out)
                        i += 1
                    }
                }
                out.append("\"")
                lastSigWasComma = false
                continue
            }

            if c == "}" || c == "]" {
                stripTrailingCommaIfNeeded()
                out.unicodeScalars.append(c)
                lastSigWasComma = false
                i += 1
                continue
            }

            if c == "," {
                out.append(",")
                lastSigWasComma = true
                i += 1
                continue
            }

            if c == "{" || c == "[" || c == ":" {
                out.unicodeScalars.append(c)
                lastSigWasComma = false
                i += 1
                continue
            }

            // Token: unquoted key, number, bool, null, undefined
            let start = i
            while i < n {
                let tc = chars[i]
                let isTokenChar = (tc >= "a" && tc <= "z")
                    || (tc >= "A" && tc <= "Z")
                    || (tc >= "0" && tc <= "9")
                    || tc == "_" || tc == "$" || tc == "." || tc == "-" || tc == "+"
                if !isTokenChar { break }
                i += 1
            }

            if i == start {
                // Unexpected character, skip safely
                i += 1
                continue
            }

            let token = String(chars[start..<i].map(Character.init))
            let nextNonWS = skipCommentsAndSpace(from: i)
            let isObjectKey = nextNonWS < n && chars[nextNonWS] == ":"

            if isObjectKey {
                out.append("\"\(token)\"")
            } else if token == "undefined" || token == "NaN" || token == "Infinity" || token == "-Infinity" {
                out.append("null")
            } else if token == "true" || token == "false" || token == "null" {
                out.append(token)
            } else if isValidJSONNumber(token) {
                out.append(token)
            } else {
                out.append("\"\(token)\"")
            }
            lastSigWasComma = false
        }

        return out.data(using: .utf8)
    }

    private static func isValidJSONNumber(_ s: String) -> Bool {
        guard !s.isEmpty else { return false }
        let pattern = #"^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$"#
        return s.range(of: pattern, options: .regularExpression) != nil
    }

    static func firstMatch(_ pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              match.numberOfRanges > 1,
              let range = Range(match.range(at: 1), in: text) else {
            return nil
        }
        return String(text[range])
    }

    // MARK: - Dynamic Dictionary Helpers

    static func str(_ dict: [String: Any], _ key: String, default fallback: String = "") -> String {
        guard let val = dict[key] else { return fallback }
        if let s = val as? String { return s }
        if let n = val as? NSNumber { return n.stringValue }
        return fallback
    }

    static func int(_ dict: [String: Any], _ key: String, default fallback: Int = 0) -> Int {
        guard let val = dict[key] else { return fallback }
        if let n = val as? Int { return n }
        if let n = val as? NSNumber { return n.intValue }
        if let s = val as? String, let parsed = Int(s.trimmingCharacters(in: .whitespaces)) { return parsed }
        return fallback
    }

    static func bool(_ dict: [String: Any], _ key: String, default fallback: Bool = false) -> Bool {
        guard let val = dict[key] else { return fallback }
        if let b = val as? Bool { return b }
        if let n = val as? NSNumber { return n.intValue != 0 }
        if let s = val as? String {
            let lower = s.trimmingCharacters(in: .whitespaces).lowercased()
            return lower == "1" || lower == "true" || lower == "on" || lower == "yes"
        }
        return fallback
    }
}
