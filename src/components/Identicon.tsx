import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { hashSha256 } from '../modules/crypto/primitives';
import { utf8ToBytes } from '../modules/crypto/encoding';
import { sanitizeAvatarDataUrl } from '../modules/security/sanitize';

interface IdenticonProps {
  seed: string;
  label: string;
  size?: number;
  isGroup?: boolean;
  avatarDataUrl?: string | null;
  isOnline?: boolean;
}

export const Identicon: React.FC<IdenticonProps> = ({
  seed,
  label,
  size = 40,
  isGroup = false,
  avatarDataUrl,
  isOnline,
}) => {
  const digest = hashSha256(utf8ToBytes(seed || label));
  const hue = Math.round((digest[0] / 255) * 360);
  const accentHue = (hue + 54) % 360;
  const initials =
    label
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .map((p) => p[0]?.toUpperCase() || '')
      .join('') || 'NV';

  const cells: boolean[] = [];
  for (let row = 0; row < 5; row++) {
    for (let col = 0; col < 3; col++) {
      const bit = (digest[(row * 3 + col) % digest.length] & 1) === 1;
      cells[row * 5 + col] = bit;
      cells[row * 5 + (4 - col)] = bit;
    }
  }

  const radiusClass = size >= 64 ? 'rounded-3xl' : size >= 44 ? 'rounded-2xl' : 'rounded-xl';

  const safeAvatarUrl = sanitizeAvatarDataUrl(avatarDataUrl);

  return (
    <div style={{ width: size, height: size }} className="relative shrink-0 select-none">
      <div
        className={`w-full h-full ${radiusClass} overflow-hidden border border-slate-200 dark:border-white/10 flex items-center justify-center bg-slate-100 dark:bg-[#141422]`}
        aria-label={label}
      >
        {safeAvatarUrl ? (
          <img src={safeAvatarUrl} alt={label} className="w-full h-full object-cover" />
        ) : (
          <>
            <svg viewBox="0 0 25 25" className="absolute inset-0 w-full h-full opacity-40" aria-hidden="true">
              <rect width="25" height="25" fill={`hsl(${hue}, 45%, 18%)`} />
              {cells.map((active, idx) => {
                if (!active) return null;
                const x = (idx % 5) * 5;
                const y = Math.floor(idx / 5) * 5;
                return (
                  <rect
                    key={idx}
                    x={x}
                    y={y}
                    width="5"
                    height="5"
                    fill={isGroup ? `hsl(${accentHue}, 75%, 64%)` : `hsl(${hue}, 78%, 66%)`}
                  />
                );
              })}
            </svg>
            <span
              className="relative z-10 font-display font-semibold text-slate-900 dark:text-white tracking-tight"
              style={{ fontSize: Math.max(11, Math.round(size * 0.34)) }}
            >
              {initials}
            </span>
          </>
        )}
      </div>

      {isOnline === true && (
        <span
          title="Active now"
          className="absolute -bottom-0.5 -right-0.5 w-3 h-3 rounded-full bg-emerald-500 ring-2 ring-white dark:ring-[#0D0E16]"
        />
      )}
    </div>
  );
};

interface QrCanvasProps {
  value: string;
  size?: number;
}

export const QrDisplay: React.FC<QrCanvasProps> = ({ value, size = 200 }) => {
  const [dataUrl, setDataUrl] = useState<string>('');

  useEffect(() => {
    let active = true;
    QRCode.toDataURL(value, {
      width: size,
      margin: 2,
      color: {
        dark: '#09090D',
        light: '#FFFFFF',
      },
      errorCorrectionLevel: 'M',
    })
      .then((url) => {
        if (active) setDataUrl(url);
      })
      .catch(() => {
        if (active) setDataUrl('');
      });
    return () => {
      active = false;
    };
  }, [value, size]);

  if (!dataUrl) {
    return (
      <div
        style={{ width: size, height: size }}
        className="rounded-2xl bg-slate-100 dark:bg-[#141422] border border-slate-200 dark:border-[#24243A] flex items-center justify-center text-xs text-slate-500 dark:text-slate-400"
      >
        Generating QR...
      </div>
    );
  }

  return (
    <div className="p-3 rounded-2xl bg-white inline-flex items-center justify-center border border-slate-200 dark:border-white/10 shadow-sm">
      <img src={dataUrl} alt="Verification QR Code" width={size} height={size} className="block rounded-lg" />
    </div>
  );
};
