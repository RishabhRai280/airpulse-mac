cask "airpulse" do
  version "1.0.0"
  sha256 :no_check # Replace with `shasum -a 256 build/AirPulse-HomeWiFi-Universal.dmg` on release

  url "https://github.com/RishabhRai280/airpulse-mac/releases/download/v#{version}/AirPulse-HomeWiFi-Universal.dmg"
  name "AirPulse (HomeWiFi)"
  desc "Universal macOS Wi-Fi health, LAN discovery, channel analyzer, and DNS site blocker"
  homepage "https://github.com/RishabhRai280/airpulse-mac"

  depends_on macos: ">= :sonoma"

  app "HomeWiFi.app"

  zap trash: [
    "~/Library/Application Support/HomeWiFi",
    "~/Library/Preferences/local.homewifi.dashboard.plist",
  ]
end
