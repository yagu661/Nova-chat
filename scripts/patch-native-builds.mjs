#!/usr/bin/env node
/**
 * Patches generated Capacitor Android & iOS project files during CI/CD builds:
 * - Applies semantic versionName and monotonic integer versionCode from tag/input
 * - Enables WindowManager.LayoutParams.FLAG_SECURE in Android MainActivity.java
 *   so sensitive screens block OS screenshots and recent-app previews on Android.
 */

import fs from 'node:fs';
import path from 'node:path';

const rawVersion = (process.env.NOVA_VERSION || '1.0.0').replace(/^v/, '');
const parts = rawVersion.split('.').map((n) => Number.parseInt(n, 10) || 0);
const [major = 1, minor = 0, patch = 0] = parts;
const versionCode = Math.max(1, major * 10000 + minor * 100 + patch);

// 1. Patch Android build.gradle & MainActivity.java
const androidGradlePath = path.resolve('android/app/build.gradle');
if (fs.existsSync(androidGradlePath)) {
  let gradle = fs.readFileSync(androidGradlePath, 'utf8');
  gradle = gradle.replace(/versionCode\s+\d+/, `versionCode ${versionCode}`);
  gradle = gradle.replace(/versionName\s+"[^"]*"/, `versionName "${rawVersion}"`);
  fs.writeFileSync(androidGradlePath, gradle);
  console.log(`Patched Android build.gradle -> versionName=${rawVersion}, versionCode=${versionCode}`);
}

const mainActivityCandidates = [
  path.resolve('android/app/src/main/java/chat/nova/app/MainActivity.java'),
  path.resolve('android/app/src/main/kotlin/chat/nova/app/MainActivity.kt'),
];

for (const candidate of mainActivityCandidates) {
  if (!fs.existsSync(candidate)) continue;
  let src = fs.readFileSync(candidate, 'utf8');
  if (!src.includes('FLAG_SECURE')) {
    if (candidate.endsWith('.java')) {
      src = src.replace(
        'import com.getcapacitor.BridgeActivity;',
        'import android.os.Bundle;\nimport android.view.WindowManager;\nimport com.getcapacitor.BridgeActivity;'
      );
      src = src.replace(
        /public class MainActivity extends BridgeActivity \{[\s\S]*?\}/,
        `public class MainActivity extends BridgeActivity {\n  @Override\n  public void onCreate(Bundle savedInstanceState) {\n    super.onCreate(savedInstanceState);\n    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);\n  }\n}`
      );
    } else {
      src = src.replace(
        'import com.getcapacitor.BridgeActivity',
        'import android.os.Bundle\nimport android.view.WindowManager\nimport com.getcapacitor.BridgeActivity'
      );
      src = src.replace(
        /class MainActivity : BridgeActivity\(\)[\s\S]*/,
        `class MainActivity : BridgeActivity() {\n  override fun onCreate(savedInstanceState: Bundle?) {\n    super.onCreate(savedInstanceState)\n    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)\n  }\n}\n`
      );
    }
    fs.writeFileSync(candidate, src);
    console.log(`Injected Android FLAG_SECURE into ${candidate}`);
  }
}

// 2. Patch iOS Info.plist marketing version and build number if present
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
  fs.writeFileSync(iosPlistPath, plist);
  console.log(`Patched iOS Info.plist -> CFBundleShortVersionString=${rawVersion}, CFBundleVersion=${versionCode}`);
}
