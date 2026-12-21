import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  private var deepLinkChannel: FlutterMethodChannel?
  private var pendingInitialUrl: String?
  private var dartReady = false

  func setupDeepLinkChannel(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: "com.chenzi.kuropass/deeplink",
      binaryMessenger: messenger
    )
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else {
        result(nil)
        return
      }
      if call.method == "getInitialLink" {
        self.dartReady = true
        result(self.pendingInitialUrl)
        self.pendingInitialUrl = nil
      } else {
        result(FlutterMethodNotImplemented)
      }
    }
    self.deepLinkChannel = channel
  }

  override func application(_ application: NSApplication, open urls: [URL]) {
    guard let match = urls.first(where: { $0.scheme?.lowercased() == "kuropass" })?.absoluteString else {
      return
    }
    if dartReady, let channel = deepLinkChannel {
      channel.invokeMethod("onDeepLink", arguments: match)
    } else {
      pendingInitialUrl = match
    }
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
