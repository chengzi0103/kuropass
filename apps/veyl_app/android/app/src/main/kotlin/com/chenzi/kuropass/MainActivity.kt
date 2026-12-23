package com.chenzi.kuropass

import android.content.Intent
import android.os.Bundle
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterFragmentActivity() {
    private val channelName = "com.chenzi.kuropass/deeplink"
    private var deepLinkChannel: MethodChannel? = null
    private var pendingInitialUrl: String? = null
    private var dartReady = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        captureDeepLink(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureDeepLink(intent)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
        channel.setMethodCallHandler { call, result ->
            if (call.method == "getInitialLink") {
                dartReady = true
                result.success(pendingInitialUrl)
                pendingInitialUrl = null
            } else {
                result.notImplemented()
            }
        }
        deepLinkChannel = channel
    }

    private fun captureDeepLink(intent: Intent?) {
        val data = intent?.dataString?.trim() ?: return
        if (!data.startsWith("kuropass://", ignoreCase = true)) return
        if (dartReady && deepLinkChannel != null) {
            deepLinkChannel?.invokeMethod("onDeepLink", data)
        } else {
            pendingInitialUrl = data
        }
    }
}
