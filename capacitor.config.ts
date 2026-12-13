/**
 * Capacitor Cross-Platform Mobile Build Configuration for NOVA Chat
 *
 * Used by `.github/workflows/android-build.yml` and `.github/workflows/ios-build.yml`
 * to package the compiled `dist/` bundle into native Android APKs and iOS Archives/IPAs.
 */
export interface CapacitorBuildConfig {
  appId: string;
  appName: string;
  webDir: string;
  server: {
    androidScheme: string;
    iosScheme: string;
  };
  android: {
    allowMixedContent: boolean;
    captureInput: boolean;
    webContentsDebuggingEnabled: boolean;
  };
  ios: {
    contentInset: string;
    allowsLinkPreview: boolean;
  };
}

const config: CapacitorBuildConfig = {
  appId: 'chat.nova.app',
  appName: 'NOVA Chat',
  webDir: 'dist',
  server: {
    androidScheme: 'https',
    iosScheme: 'https',
  },
  android: {
    allowMixedContent: false,
    captureInput: true,
    webContentsDebuggingEnabled: false,
  },
  ios: {
    contentInset: 'automatic',
    allowsLinkPreview: false,
  },
};

export default config;
