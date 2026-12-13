/**
 * Subtle Haptic & Accessibility Feedback Helpers
 */

export type HapticKind = 'light' | 'success' | 'warning';

export function triggerHaptic(enabled: boolean, kind: HapticKind = 'light'): void {
  if (!enabled || typeof navigator === 'undefined' || typeof navigator.vibrate !== 'function') {
    return;
  }
  try {
    if (kind === 'light') navigator.vibrate(10);
    else if (kind === 'success') navigator.vibrate([12, 28, 16]);
    else navigator.vibrate([22, 30, 22]);
  } catch {
    // Ignore unsupported platforms
  }
}
