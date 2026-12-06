import AppKit
import Combine
import CoreLocation
import Foundation

@MainActor
final class LocationPermissionManager: NSObject, ObservableObject {
    static let shared = LocationPermissionManager()

    @Published private(set) var status: CLAuthorizationStatus
    var onAuthorized: (() -> Void)?

    private let manager = CLLocationManager()

    private override init() {
        self.status = manager.authorizationStatus
        super.init()
        manager.delegate = self
    }

    var isAuthorized: Bool {
        status == .authorized || status == .authorizedAlways
    }

    func refreshStatus() {
        let current = manager.authorizationStatus
        if current != status {
            status = current
        }
    }

    func requestOrOpenSettings() {
        refreshStatus()
        switch status {
        case .notDetermined:
            manager.requestWhenInUseAuthorization()
        case .denied, .restricted:
            openLocationSettings()
        case .authorized, .authorizedAlways:
            onAuthorized?()
        @unknown default:
            openLocationSettings()
        }
    }

    func openLocationSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
            NSWorkspace.shared.open(url)
        }
    }
}

extension LocationPermissionManager: CLLocationManagerDelegate {
    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let newStatus = manager.authorizationStatus
        Task { @MainActor [weak self] in
            guard let self else { return }
            let wasAuthorized = self.isAuthorized
            self.status = newStatus
            if self.isAuthorized && !wasAuthorized {
                self.onAuthorized?()
            }
        }
    }
}
