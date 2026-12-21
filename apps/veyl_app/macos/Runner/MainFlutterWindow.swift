import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    self.contentViewController = flutterViewController
    self.setContentSize(NSSize(width: 1180, height: 760))
    self.minSize = NSSize(width: 860, height: 580)
    self.title = "KuroPass"
    self.center()

    RegisterGeneratedPlugins(registry: flutterViewController)
    if let delegate = NSApp.delegate as? AppDelegate {
      delegate.setupDeepLinkChannel(messenger: flutterViewController.engine.binaryMessenger)
    }

    super.awakeFromNib()
  }
}
