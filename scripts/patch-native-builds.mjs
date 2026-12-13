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

const MAVEN_MIRROR_URL = 'https://maven-central.storage-download.googleapis.com/maven2/';

function injectMavenMirrorIntoGradle(filePath) {
  if (!fs.existsSync(filePath)) return;
  let content = fs.readFileSync(filePath, 'utf8');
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

// 1d. Patch Android app/build.gradle & MainActivity.java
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
