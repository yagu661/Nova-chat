/**
 * NOVA Chat Content & Media Sanitization Helpers
 *
 * Defends the React / Capacitor WebView against:
 * - Stored XSS via javascript: / data:text/html / data:image/svg+xml attachments & downloads
 * - IP-tracking leaks via remote https:// / http:// avatar or attachment URLs
 * - Right-to-Left Override (RTLO) filename spoofing and path traversal in downloads
 */

const SAFE_IMAGE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/gif',
  'image/avif',
]);

const SAFE_AUDIO_MIMES = new Set([
  'audio/mpeg',
  'audio/mp3',
  'audio/mp4',
  'audio/ogg',
  'audio/wav',
  'audio/webm',
  'audio/aac',
]);

const SAFE_VIDEO_MIMES = new Set([
  'video/mp4',
  'video/webm',
]);

const SAFE_DOC_MIMES = new Set([
  'application/pdf',
  'text/plain',
  'application/json',
  'application/zip',
  'application/octet-stream',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

const DATA_URL_RE = /^data:([a-zA-Z0-9!#$&^_.+-]+\/[a-zA-Z0-9!#$&^_.+-]+)(?:;[a-zA-Z0-9=._-]+)*;base64,([A-Za-z0-9+/=\s]+)$/;

export function sanitizeAvatarDataUrl(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length > 2_000_000) return null;
  const match = DATA_URL_RE.exec(trimmed);
  if (!match) return null;
  const mime = match[1].toLowerCase();
  if (!SAFE_IMAGE_MIMES.has(mime)) return null;
  return `data:${mime};base64,${match[2].replace(/\s+/g, '')}`;
}

export function sanitizeMediaDataUrl(
  raw: string | null | undefined,
  kind: 'image' | 'video' | 'audio' | 'voice' | 'document'
): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length > 15_000_000) return null;
  const match = DATA_URL_RE.exec(trimmed);
  if (!match) return null;
  const mime = match[1].toLowerCase();

  let allowed = false;
  switch (kind) {
    case 'image':
      allowed = SAFE_IMAGE_MIMES.has(mime);
      break;
    case 'video':
      allowed = SAFE_VIDEO_MIMES.has(mime);
      break;
    case 'audio':
    case 'voice':
      allowed = SAFE_AUDIO_MIMES.has(mime) || SAFE_VIDEO_MIMES.has(mime);
      break;
    case 'document':
      allowed = SAFE_IMAGE_MIMES.has(mime) || SAFE_AUDIO_MIMES.has(mime) || SAFE_DOC_MIMES.has(mime);
      break;
  }
  if (!allowed) return null;
  return `data:${mime};base64,${match[2].replace(/\s+/g, '')}`;
}

export function sanitizeSafeText(raw: unknown, maxLength = 4096): string {
  if (typeof raw !== 'string') return '';
  // Remove C0 control chars except tab/newline/CR, plus RTL/LTR bidi overrides
  return raw
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, '')
    .slice(0, maxLength);
}

export function sanitizeFileName(raw: unknown, fallback = 'attachment.bin'): string {
  if (typeof raw !== 'string') return fallback;
  const cleaned = raw
    .replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/[/\\:*?"<>|]/g, '_')
    .replace(/\.{2,}/g, '.')
    .trim()
    .slice(0, 120);
  return cleaned || fallback;
}

export function safeDownloadDataUrl(rawDataUrl: string, rawFileName: string): boolean {
  const safeUrl = sanitizeMediaDataUrl(rawDataUrl, 'document');
  if (!safeUrl || typeof document === 'undefined') return false;
  const match = DATA_URL_RE.exec(safeUrl);
  if (!match) return false;

  const b64 = match[2];
  const binStr = atob(b64);
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) {
    bytes[i] = binStr.charCodeAt(i);
  }
  // Force non-executable octet-stream when downloading arbitrary files
  const mime = match[1].toLowerCase();
  const safeDownloadMime = mime === 'application/pdf' || mime === 'text/plain' ? mime : 'application/octet-stream';
  const blob = new Blob([bytes], { type: safeDownloadMime });
  const objectUrl = URL.createObjectURL(blob);

  try {
    const a = document.createElement('a');
    a.href = objectUrl;
    a.download = sanitizeFileName(rawFileName);
    a.rel = 'noopener noreferrer';
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
  }
  return true;
}
