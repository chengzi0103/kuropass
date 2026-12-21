import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    if let url = launchOptions?[.url] as? URL, url.scheme?.lowercased() == "kuropass" {
      KuroPassDeepLinkPlugin.shared.enqueue(url: url.absoluteString)
    }
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "KuroPassDeepLinkPlugin") {
      KuroPassDeepLinkPlugin.register(with: registrar)
    }
  }
}

final class KuroPassDeepLinkPlugin: NSObject, FlutterPlugin {
  static let shared = KuroPassDeepLinkPlugin()

  private var channel: FlutterMethodChannel?
  private var pendingInitialUrl: String?
  private var dartReady = false

  static func register(with registrar: FlutterPluginRegistrar) {
    let instance = KuroPassDeepLinkPlugin.shared
    let channel = FlutterMethodChannel(
      name: "com.chenzi.kuropass/deeplink",
      binaryMessenger: registrar.messenger()
    )
    instance.channel = channel
    registrar.addMethodCallDelegate(instance, channel: channel)
    registrar.addApplicationDelegate(instance)
    if #available(iOS 13.0, *) {
      registrar.addSceneDelegate(instance)
    }
  }

  func enqueue(url: String) {
    if dartReady, let channel = channel {
      channel.invokeMethod("onDeepLink", arguments: url)
    } else {
      pendingInitialUrl = url
    }
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    if call.method == "getInitialLink" {
      dartReady = true
      result(pendingInitialUrl)
      pendingInitialUrl = nil
    } else {
      result(FlutterMethodNotImplemented)
    }
  }

  func application(
    _ application: UIApplication,
    open url: URL,
    options: [UIApplication.OpenURLOptionsKey: Any] = [:]
  ) -> Bool {
    guard url.scheme?.lowercased() == "kuropass" else {
      return false
    }
    enqueue(url: url.absoluteString)
    return true
  }
}

@available(iOS 13.0, *)
extension KuroPassDeepLinkPlugin: FlutterSceneLifeCycleDelegate {
  func scene(
    _ scene: UIScene,
    willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions?
  ) -> Bool {
    guard let match = connectionOptions?.urlContexts.first(where: {
      $0.url.scheme?.lowercased() == "kuropass"
    })?.url.absoluteString else {
      return false
    }
    enqueue(url: match)
    return true
  }

  func scene(
    _ scene: UIScene,
    openURLContexts URLContexts: Set<UIOpenURLContext>
  ) -> Bool {
    guard let match = URLContexts.first(where: {
      $0.url.scheme?.lowercased() == "kuropass"
    })?.url.absoluteString else {
      return false
    }
    enqueue(url: match)
    return true
  }
}
