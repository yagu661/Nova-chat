#!/usr/bin/env node
/**
 * Patches generated Capacitor Android & iOS project files during CI/CD builds:
 * - Applies semantic versionName and monotonic integer versionCode from tag/input
 * - Configures Maven Central mirror & Gradle HTTP timeouts for CI resilience
 * - Android hardening:
 *   * WindowManager.LayoutParams.FLAG_SECURE in MainActivity (blocks OS screenshots/recents)
 *   * Hardened WebView settings (blocks file://, content://, mixed content, debugging)
 *   * Enforces android:allowBackup="false", usesCleartextTraffic="false",
 *     network_security_config.xml, and Android 12+ data_extraction_rules.xml
 *   * Enables R8 minification & resource shrinking in release builds + Capacitor ProGuard rules
 * - iOS hardening:
 *   * Excludes Library/WebKit, Application Support, and Documents from iCloud/iTunes backup
 *   * Injects App-Switcher blur curtain, UIScreen.isCaptured recording blur, and
 *     UIApplication.userDidTakeScreenshotNotification bridge events -> nova:ios-capture-detected
 *   * Hardens Info.plist (ATS, disables UIFileSharingEnabled) & writes PrivacyInfo.xcprivacy
 */

import fs from 'node:fs';
import path from 'node:path';

const rawVersion = (process.env.NOVA_VERSION || '1.0.0').replace(/^v/, '');
const parts = rawVersion.split('.').map((n) => Number.parseInt(n, 10) || 0);
const [major = 1, minor = 0, patch = 0] = parts;
const versionCode = Math.max(1, major * 10000 + minor * 100 + patch);

const MAVEN_MIRROR_URL = 'https://maven-central.storage-download.googleapis.com/maven2/';

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function injectMavenMirrorIntoGradle(filePath) {
  if (!fs.existsSync(filePath)) return;
  const content = fs.readFileSync(filePath, 'utf8');
  if (content.includes(MAVEN_MIRROR_URL)) return;

  const updated = content.replace(
    /^([ \t]*)google\(\)\r?\n([ \t]*)mavenCentral\(\)/gm,
    `$1google()\n$2maven { url "${MAVEN_MIRROR_URL}" }\n$2mavenCentral()`
  );
  if (updated !== content) {
    fs.writeFileSync(filePath, updated);
    console.log(`Configured Maven Central mirror fallback in ${filePath}`);
  }
}

function setXmlAttribute(tag, attrName, attrValue) {
  const attrRe = new RegExp(`${attrName}="[^"]*"`);
  if (attrRe.test(tag)) {
    return tag.replace(attrRe, `${attrName}="${attrValue}"`);
  }
  return tag.replace(/^<application\b/, `<application ${attrName}="${attrValue}"`);
}

function ensurePlistBoolKey(plist, key, boolVal) {
  if (plist.includes(`<key>${key}</key>`)) return plist;
  const entry = `\t<key>${key}</key>\n\t<${boolVal ? 'true' : 'false'}/>\n`;
  return plist.replace(/<\/dict>\s*<\/plist>/, `${entry}</dict>\n</plist>`);
}

function ensurePlistStringKey(plist, key, strVal) {
  if (plist.includes(`<key>${key}</key>`)) return plist;
  const entry = `\t<key>${key}</key>\n\t<string>${strVal}</string>\n`;
  return plist.replace(/<\/dict>\s*<\/plist>/, `${entry}</dict>\n</plist>`);
}

function patchIosLifecycleSwift(filePath) {
  if (!fs.existsSync(filePath)) return;
  let swift = fs.readFileSync(filePath, 'utf8');
  if (swift.includes('NovaSecurityOverlayHelper')) return;

  if (!swift.includes('import WebKit')) {
    swift = swift.replace('import UIKit', 'import UIKit\nimport WebKit');
  }

  const securityHelper = `
private enum NovaSecurityOverlayHelper {
    private static var curtainWindowView: UIVisualEffectView?
    private static var observersInstalled = false

    static func excludeSensitiveDirsFromBackup() {
        let fm = FileManager.default
        let dirs: [FileManager.SearchPathDirectory] = [.applicationSupportDirectory, .documentDirectory, .libraryDirectory]
        for dir in dirs {
            if let url = fm.urls(for: dir, in: .userDomainMask).first {
                var mutableUrl = url
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                try? mutableUrl.setResourceValues(values)
            }
        }
    }

    static func installCaptureObservers() {
        guard !observersInstalled else { return }
        observersInstalled = true
        NotificationCenter.default.addObserver(
            forName: UIApplication.userDidTakeScreenshotNotification,
            object: nil,
            queue: .main
        ) { _ in
            dispatchJsCaptureEvent(method: "iOS screenshot notification", captured: true)
        }
        NotificationCenter.default.addObserver(
            forName: UIScreen.capturedDidChangeNotification,
            object: nil,
            queue: .main
        ) { _ in
            let isCaptured = UIScreen.main.isCaptured
            updatePrivacyCurtain(show: isCaptured)
            dispatchJsCaptureEvent(
                method: isCaptured ? "iOS screen recording started" : "iOS screen recording ended",
                captured: isCaptured
            )
        }
        if UIScreen.main.isCaptured {
            updatePrivacyCurtain(show: true)
        }
    }

    static func updatePrivacyCurtain(show: Bool) {
        let window = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow } ?? UIApplication.shared.windows.first
        guard let targetWindow = window else { return }

        if show || UIScreen.main.isCaptured {
            if curtainWindowView == nil {
                let blur = UIVisualEffectView(effect: UIBlurEffect(style: .systemMaterialDark))
                blur.frame = targetWindow.bounds
                blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
                blur.tag = 99401
                curtainWindowView = blur
            }
            if let curtain = curtainWindowView, curtain.superview == nil {
                curtain.frame = targetWindow.bounds
                targetWindow.addSubview(curtain)
            }
        } else {
            curtainWindowView?.removeFromSuperview()
        }
    }

    private static func dispatchJsCaptureEvent(method: String, captured: Bool) {
        let safeMethod = method.replacingOccurrences(of: "'", with: "")
        let js = "window.dispatchEvent(new CustomEvent('nova:ios-capture-detected', { detail: { method: '\\(safeMethod)', captured: \\(captured ? "true" : "false") } }));"
        let rootVc = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow }?.rootViewController ?? UIApplication.shared.windows.first?.rootViewController
        if let bridgeVc = rootVc as? CAPBridgeViewController {
            bridgeVc.webView?.evaluateJavaScript(js, completionHandler: nil)
        }
    }
}
`;

  if (filePath.endsWith('AppDelegate.swift')) {
    swift = swift.replace(
      'return true',
      'NovaSecurityOverlayHelper.excludeSensitiveDirsFromBackup()\n        NovaSecurityOverlayHelper.installCaptureObservers()\n        return true'
    );
    swift = swift.replace(
      'func applicationWillResignActive(_ application: UIApplication) {',
      'func applicationWillResignActive(_ application: UIApplication) {\n        NovaSecurityOverlayHelper.updatePrivacyCurtain(show: true)'
    );
    swift = swift.replace(
      'func applicationDidEnterBackground(_ application: UIApplication) {',
      'func applicationDidEnterBackground(_ application: UIApplication) {\n        NovaSecurityOverlayHelper.updatePrivacyCurtain(show: true)'
    );
    swift = swift.replace(
      'func applicationDidBecomeActive(_ application: UIApplication) {',
      'func applicationDidBecomeActive(_ application: UIApplication) {\n        NovaSecurityOverlayHelper.updatePrivacyCurtain(show: false)'
    );
  } else if (filePath.endsWith('SceneDelegate.swift')) {
    swift = swift.replace(
      'func sceneWillResignActive(_ scene: UIScene) {',
      'func sceneWillResignActive(_ scene: UIScene) {\n        NovaSecurityOverlayHelper.updatePrivacyCurtain(show: true)'
    );
    swift = swift.replace(
      'func sceneDidEnterBackground(_ scene: UIScene) {',
      'func sceneDidEnterBackground(_ scene: UIScene) {\n        NovaSecurityOverlayHelper.updatePrivacyCurtain(show: true)'
    );
    swift = swift.replace(
      'func sceneDidBecomeActive(_ scene: UIScene) {',
      'func sceneDidBecomeActive(_ scene: UIScene) {\n        NovaSecurityOverlayHelper.installCaptureObservers()\n        NovaSecurityOverlayHelper.updatePrivacyCurtain(show: false)'
    );
  }

  swift += `\n${securityHelper}\n`;
  fs.writeFileSync(filePath, swift);
  console.log(`Hardened iOS lifecycle security in ${filePath}`);
}

// =========================================================================
// 1. ANDROID NATIVE HARDENING
// =========================================================================

// 1a. Configure pluginManagement repositories in android/settings.gradle
const androidSettingsPath = path.resolve('android/settings.gradle');
if (fs.existsSync(androidSettingsPath)) {
  let settings = fs.readFileSync(androidSettingsPath, 'utf8');
  if (!settings.includes('pluginManagement')) {
    settings =
      `pluginManagement {\n` +
      `    repositories {\n` +
      `        google()\n` +
      `        maven { url "${MAVEN_MIRROR_URL}" }\n` +
      `        mavenCentral()\n` +
      `        gradlePluginPortal()\n` +
      `    }\n` +
      `}\n\n` +
      settings;
    fs.writeFileSync(androidSettingsPath, settings);
    console.log(`Configured pluginManagement repositories in ${androidSettingsPath}`);
  }
}

// 1b. Configure Maven Central mirror alongside google() and mavenCentral() in Gradle build files
injectMavenMirrorIntoGradle(path.resolve('android/build.gradle'));
injectMavenMirrorIntoGradle(path.resolve('android/capacitor-cordova-android-plugins/build.gradle'));

// 1c. Harden Gradle HTTP timeouts in android/gradle.properties for CI reliability
const gradlePropsPath = path.resolve('android/gradle.properties');
if (fs.existsSync(gradlePropsPath)) {
  let props = fs.readFileSync(gradlePropsPath, 'utf8');
  if (!props.includes('org.gradle.internal.http.connectionTimeout')) {
    props +=
      `\n# Prevent premature network timeouts under CI mirror/Maven load\n` +
      `systemProp.org.gradle.internal.http.connectionTimeout=60000\n` +
      `systemProp.org.gradle.internal.http.socketTimeout=60000\n`;
    fs.writeFileSync(gradlePropsPath, props);
    console.log(`Configured Gradle HTTP timeouts in ${gradlePropsPath}`);
  }
}

// 1d. Write network_security_config.xml & data_extraction_rules.xml (Android cleartext/backup hardening)
const androidResXmlDir = path.resolve('android/app/src/main/res/xml');
if (fs.existsSync(path.resolve('android/app/src/main'))) {
  ensureDir(androidResXmlDir);
  const netSecPath = path.join(androidResXmlDir, 'network_security_config.xml');
  fs.writeFileSync(
    netSecPath,
    `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system" />
    </trust-anchors>
  </base-config>
</network-security-config>
`
  );
  const extractRulesPath = path.join(androidResXmlDir, 'data_extraction_rules.xml');
  fs.writeFileSync(
    extractRulesPath,
    `<?xml version="1.0" encoding="utf-8"?>
<data-extraction-rules>
  <cloud-backup>
    <exclude domain="root" path="." />
    <exclude domain="database" path="." />
    <exclude domain="sharedpref" path="." />
    <exclude domain="external" path="." />
  </cloud-backup>
  <device-transfer>
    <exclude domain="root" path="." />
    <exclude domain="database" path="." />
    <exclude domain="sharedpref" path="." />
    <exclude domain="external" path="." />
  </device-transfer>
</data-extraction-rules>
`
  );
  console.log(`Wrote Android network_security_config.xml & data_extraction_rules.xml`);
}

// 1e. Patch AndroidManifest.xml (allowBackup=false, usesCleartextTraffic=false, networkSecurityConfig, dataExtractionRules)
const manifestPath = path.resolve('android/app/src/main/AndroidManifest.xml');
if (fs.existsSync(manifestPath)) {
  let manifest = fs.readFileSync(manifestPath, 'utf8');
  manifest = manifest.replace(/<application\b[\s\S]*?>/, (appTag) => {
    let patched = setXmlAttribute(appTag, 'android:allowBackup', 'false');
    patched = setXmlAttribute(patched, 'android:fullBackupContent', 'false');
    patched = setXmlAttribute(patched, 'android:usesCleartextTraffic', 'false');
    patched = setXmlAttribute(patched, 'android:networkSecurityConfig', '@xml/network_security_config');
    patched = setXmlAttribute(patched, 'android:dataExtractionRules', '@xml/data_extraction_rules');
    return patched;
  });
  fs.writeFileSync(manifestPath, manifest);
  console.log(`Hardened AndroidManifest.xml (allowBackup=false, usesCleartextTraffic=false)`);
}

// 1f. Patch Android app/build.gradle (versionCode/Name + R8 minifyEnabled & shrinkResources on release)
const androidGradlePath = path.resolve('android/app/build.gradle');
if (fs.existsSync(androidGradlePath)) {
  let gradle = fs.readFileSync(androidGradlePath, 'utf8');
  gradle = gradle.replace(/versionCode\s+\d+/, `versionCode ${versionCode}`);
  gradle = gradle.replace(/versionName\s+"[^"]*"/, `versionName "${rawVersion}"`);
  gradle = gradle.replace(/minifyEnabled\s+false/, 'minifyEnabled true\n            shrinkResources true');
  fs.writeFileSync(androidGradlePath, gradle);
  console.log(`Patched Android build.gradle -> versionName=${rawVersion}, versionCode=${versionCode}, R8 minifyEnabled=true`);
}

// Ensure Capacitor R8 / ProGuard keep rules preserve native JS bridge classes
const proguardRulesPath = path.resolve('android/app/proguard-rules.pro');
if (fs.existsSync(path.resolve('android/app'))) {
  const existingRules = fs.existsSync(proguardRulesPath) ? fs.readFileSync(proguardRulesPath, 'utf8') : '';
  if (!existingRules.includes('com.getcapacitor.**')) {
    const keepRules = `
# NOVA Chat + Capacitor R8 Keep Rules
-keep class com.getcapacitor.** { *; }
-keep class * extends com.getcapacitor.Plugin { *; }
-keepclassmembers class * {
    @com.getcapacitor.PluginMethod <methods>;
}
-keep class chat.nova.app.** { *; }
-keepattributes *Annotation*,JavascriptInterface
`;
    fs.writeFileSync(proguardRulesPath, `${existingRules}\n${keepRules}`.trimStart());
    console.log(`Updated Capacitor R8 keep rules in ${proguardRulesPath}`);
  }
}

// 1g. Patch MainActivity.java / MainActivity.kt (FLAG_SECURE + hardened WebView settings)
const mainActivityCandidates = [
  path.resolve('android/app/src/main/java/chat/nova/app/MainActivity.java'),
  path.resolve('android/app/src/main/kotlin/chat/nova/app/MainActivity.kt'),
];

for (const candidate of mainActivityCandidates) {
  if (!fs.existsSync(candidate)) continue;
  let src = fs.readFileSync(candidate, 'utf8');
  if (!src.includes('NovaHardenedWebView')) {
    if (candidate.endsWith('.java')) {
      if (!src.includes('android.os.Bundle')) {
        src = src.replace(
          'import com.getcapacitor.BridgeActivity;',
          'import android.os.Bundle;\nimport android.view.WindowManager;\nimport android.webkit.WebSettings;\nimport android.webkit.WebView;\nimport com.getcapacitor.BridgeActivity;'
        );
      }
      src = src.replace(
        /public class MainActivity extends BridgeActivity\s*\{[\s\S]*\}/,
        `public class MainActivity extends BridgeActivity {
  // NovaHardenedWebView
  @Override
  public void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
    WebView.setWebContentsDebuggingEnabled(false);
    if (this.bridge != null && this.bridge.getWebView() != null) {
      WebSettings settings = this.bridge.getWebView().getSettings();
      settings.setAllowFileAccess(false);
      settings.setAllowFileAccessFromFileURLs(false);
      settings.setAllowUniversalAccessFromFileURLs(false);
      settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
      settings.setSaveFormData(false);
      settings.setGeolocationEnabled(false);
    }
  }
}`
      );
    } else {
      if (!src.includes('android.os.Bundle')) {
        src = src.replace(
          'import com.getcapacitor.BridgeActivity',
          'import android.os.Bundle\nimport android.view.WindowManager\nimport android.webkit.WebSettings\nimport android.webkit.WebView\nimport com.getcapacitor.BridgeActivity'
        );
      }
      src = src.replace(
        /class MainActivity : BridgeActivity\(\)[\s\S]*/,
        `class MainActivity : BridgeActivity() {
  // NovaHardenedWebView
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    WebView.setWebContentsDebuggingEnabled(false)
    bridge?.webView?.settings?.apply {
      allowFileAccess = false
      allowFileAccessFromFileURLs = false
      allowUniversalAccessFromFileURLs = false
      mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
      saveFormData = false
      setGeolocationEnabled(false)
    }
  }
}
`
      );
    }
    fs.writeFileSync(candidate, src);
    console.log(`Injected Android FLAG_SECURE and WebView hardening into ${candidate}`);
  }
}

// =========================================================================
// 2. iOS NATIVE HARDENING
// =========================================================================

// 2a. Patch iOS Info.plist marketing version, build number, ATS, and file sharing controls
const iosPlistPath = path.resolve('ios/App/App/Info.plist');
if (fs.existsSync(iosPlistPath)) {
  let plist = fs.readFileSync(iosPlistPath, 'utf8');
  plist = plist.replace(
    /(<key>CFBundleShortVersionString<\/key>\s*<string>)[^<]*(<\/string>)/,
    `$1${rawVersion}$2`
  );
  plist = plist.replace(
    /(<key>CFBundleVersion<\/key>\s*<string>)[^<]*(<\/string>)/,
    `$1${versionCode}$2`
  );
  plist = ensurePlistBoolKey(plist, 'UIFileSharingEnabled', false);
  plist = ensurePlistBoolKey(plist, 'LSSupportsOpeningDocumentsInPlace', false);
  plist = ensurePlistStringKey(
    plist,
    'NSCameraUsageDescription',
    'NOVA Chat uses your camera only when you explicitly start an end-to-end encrypted video call.'
  );
  plist = ensurePlistStringKey(
    plist,
    'NSMicrophoneUsageDescription',
    'NOVA Chat uses your microphone only for encrypted voice notes and WebRTC calls.'
  );
  if (!plist.includes('<key>NSAppTransportSecurity</key>')) {
    plist = plist.replace(
      /<\/dict>\s*<\/plist>/,
      `\t<key>NSAppTransportSecurity</key>\n\t<dict>\n\t\t<key>NSAllowsArbitraryLoads</key>\n\t\t<false/>\n\t</dict>\n</dict>\n</plist>`
    );
  }
  fs.writeFileSync(iosPlistPath, plist);
  console.log(`Hardened iOS Info.plist -> CFBundleShortVersionString=${rawVersion}, CFBundleVersion=${versionCode}`);
}

// 2b. Generate Apple Privacy Manifest (PrivacyInfo.xcprivacy)
const iosAppDir = path.resolve('ios/App/App');
if (fs.existsSync(iosAppDir)) {
  const privacyManifestPath = path.join(iosAppDir, 'PrivacyInfo.xcprivacy');
  fs.writeFileSync(
    privacyManifestPath,
    `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>NSPrivacyTracking</key>
	<false/>
	<key>NSPrivacyTrackingDomains</key>
	<array/>
	<key>NSPrivacyCollectedDataTypes</key>
	<array/>
	<key>NSPrivacyAccessedAPITypes</key>
	<array>
		<dict>
			<key>NSPrivacyAccessedAPIType</key>
			<string>NSPrivacyAccessedAPICategoryUserDefaults</string>
			<key>NSPrivacyAccessedAPITypeReasons</key>
			<array>
				<string>CA92.1</string>
			</array>
		</dict>
	</array>
</dict>
</plist>
`
  );
  console.log(`Wrote Apple PrivacyInfo.xcprivacy manifest in ${privacyManifestPath}`);
}

// 2c. Patch AppDelegate.swift & SceneDelegate.swift for app-switcher blur, iCloud backup exclusion, and capture alerts
patchIosLifecycleSwift(path.resolve('ios/App/App/AppDelegate.swift'));
patchIosLifecycleSwift(path.resolve('ios/App/App/SceneDelegate.swift'));
