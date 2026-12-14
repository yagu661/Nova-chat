/**
 * NOVA Chat Screen-Capture Mitigation & Honest Platform Limitations
 *
 * Platform Truthfulness:
 * - Android Native (Flutter/Kotlin): FLAG_SECURE prevents OS screenshots, screen recordings,
 *   and recent-app switcher thumbnails on protected activities.
 * - iOS Native (Flutter/Swift): iOS does NOT allow apps to universally block hardware screenshots.
 *   Apps use UIApplication.userDidTakeScreenshotNotification and UIScreen.isCaptured to detect
 *   captures, obscure sensitive UI layers during recording, and notify conversation peers.
 * - Web Browser: Browsers cannot block OS-level PrintScreen, external cameras, or OS screen
 *   recorders. We implement the strongest browser-supported mitigations: blur curtain on window
 *   blur/visibility change, capture-shortcut detection with peer notification, and copy controls.
 */

export interface PlatformCaptureCapability {
  platform: 'Android (Native)' | 'iOS (Native)' | 'Web / Desktop Browser';
  canBlockScreenshots: boolean;
  mechanism: string;
  limitation: string;
}

export const PLATFORM_CAPTURE_CAPABILITIES: PlatformCaptureCapability[] = [
  {
    platform: 'Android (Native)',
    canBlockScreenshots: true,
    mechanism: 'WindowManager.LayoutParams.FLAG_SECURE on protected chat and key screens.',
    limitation: 'Blocks OS capture and app-switcher previews, but cannot stop an external camera photographing the screen.',
  },
  {
    platform: 'iOS (Native)',
    canBlockScreenshots: false,
    mechanism: 'Detects screenshots via userDidTakeScreenshotNotification & screen recording via UIScreen.isCaptured, blurs sensitive content, and notifies peers.',
    limitation: 'Apple iOS does not expose a public API to block hardware screenshots universally.',
  },
  {
    platform: 'Web / Desktop Browser',
    canBlockScreenshots: false,
    mechanism: 'Applies privacy blur curtain on focus loss, detects common OS capture shortcuts, enforces copy restrictions, and alerts peers when capture heuristics fire.',
    limitation: 'Web browsers cannot prevent OS-level screen capture tools or external cameras.',
  },
];

export function attachWebCaptureMitigations(options: {
  enabled: boolean;
  curtainOnBlur: boolean;
  onCurtainChange: (blurred: boolean) => void;
  onCaptureSuspected: (method: string) => void;
}): () => void {
  if (!options.enabled || typeof window === 'undefined') {
    options.onCurtainChange(false);
    return () => {};
  }

  const handleVisibility = () => {
    if (options.curtainOnBlur) {
      options.onCurtainChange(document.hidden);
    }
  };

  const handleBlur = () => {
    if (options.curtainOnBlur) {
      options.onCurtainChange(true);
    }
  };

  const handleFocus = () => {
    options.onCurtainChange(false);
  };

  const handleKeyDown = (e: KeyboardEvent) => {
    const isPrintScreen = e.key === 'PrintScreen';
    const isMacShot = e.metaKey && e.shiftKey && ['3', '4', '5'].includes(e.key);
    const isWinSnip = e.metaKey && e.shiftKey && e.key.toLowerCase() === 's';

    if (isPrintScreen || isMacShot || isWinSnip) {
      options.onCurtainChange(true);
      options.onCaptureSuspected(
        isPrintScreen ? 'PrintScreen key' : isMacShot ? 'macOS capture shortcut' : 'Windows snipping shortcut'
      );
      setTimeout(() => {
        if (document.hasFocus()) options.onCurtainChange(false);
      }, 1400);
    }
  };

  const handleNativeIosCapture = (ev: Event) => {
    const detail = (ev as CustomEvent<{ method?: string; captured?: boolean }>).detail;
    const method = detail?.method || 'iOS screen capture';
    if (detail?.captured === false) {
      options.onCurtainChange(false);
      return;
    }
    options.onCurtainChange(true);
    options.onCaptureSuspected(method);
    if (method.includes('screenshot')) {
      setTimeout(() => {
        if (document.hasFocus()) options.onCurtainChange(false);
      }, 1500);
    }
  };

  document.addEventListener('visibilitychange', handleVisibility);
  window.addEventListener('blur', handleBlur);
  window.addEventListener('focus', handleFocus);
  window.addEventListener('keydown', handleKeyDown);
  window.addEventListener('nova:ios-capture-detected', handleNativeIosCapture);

  return () => {
    document.removeEventListener('visibilitychange', handleVisibility);
    window.removeEventListener('blur', handleBlur);
    window.removeEventListener('focus', handleFocus);
    window.removeEventListener('keydown', handleKeyDown);
    window.removeEventListener('nova:ios-capture-detected', handleNativeIosCapture);
  };
}
