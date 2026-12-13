import React, { useEffect, useRef, useState } from 'react';
import { motion } from 'motion/react';
import {
  Mic,
  MicOff,
  Phone,
  PhoneOff,
  ShieldCheck,
  Video,
  VideoOff,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { ActiveCallSession } from '../modules/calling/webrtcCall';
import { Identicon } from './Identicon';

interface CallOverlayProps {
  call: ActiveCallSession | null;
  onAcceptIncoming: () => void;
  onRejectIncoming: () => void;
  onHangup: () => void;
  onToggleMute: () => void;
  onToggleCamera: () => void;
  onToggleSpeaker: () => void;
}

export const CallOverlay: React.FC<CallOverlayProps> = ({
  call,
  onAcceptIncoming,
  onRejectIncoming,
  onHangup,
  onToggleMute,
  onToggleCamera,
  onToggleSpeaker,
}) => {
  const localVideoRef = useRef<HTMLVideoElement | null>(null);
  const remoteVideoRef = useRef<HTMLVideoElement | null>(null);
  const remoteAudioRef = useRef<HTMLAudioElement | null>(null);
  const [elapsedSec, setElapsedSec] = useState(0);

  useEffect(() => {
    if (localVideoRef.current && call?.localStream) {
      localVideoRef.current.srcObject = call.localStream;
    }
  }, [call?.localStream]);

  const remoteStreams = call ? Object.values(call.remoteStreams) : [];
  const primaryRemoteStream = remoteStreams[0] ?? null;

  useEffect(() => {
    if (remoteVideoRef.current && primaryRemoteStream) {
      remoteVideoRef.current.srcObject = primaryRemoteStream;
    }
    if (remoteAudioRef.current && primaryRemoteStream) {
      remoteAudioRef.current.srcObject = primaryRemoteStream;
      remoteAudioRef.current.muted = !!call?.speakerMuted;
    }
  }, [primaryRemoteStream, call?.speakerMuted]);

  useEffect(() => {
    if (!call?.startedAt || call.status !== 'active') {
      setElapsedSec(0);
      return;
    }
    const timer = setInterval(() => {
      setElapsedSec(Math.max(0, Math.floor((Date.now() - call.startedAt!) / 1000)));
    }, 1000);
    return () => clearInterval(timer);
  }, [call?.startedAt, call?.status]);

  if (!call || call.status === 'idle') return null;

  const mins = String(Math.floor(elapsedSec / 60)).padStart(2, '0');
  const secs = String(elapsedSec % 60).padStart(2, '0');

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className="fixed inset-0 z-50 bg-slate-950/95 dark:bg-[#07070D]/95 backdrop-blur-xl flex flex-col justify-between p-6 text-white"
    >
      <audio ref={remoteAudioRef} autoPlay playsInline className="hidden" />

      {/* Top security verification header */}
      <div className="max-w-3xl w-full mx-auto flex items-center justify-between gap-4">
        <div className="flex items-center gap-2.5 text-xs text-slate-300">
          <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0" />
          <span>E2EE Signaling · DTLS-SRTP Media</span>
          {call.groupId && (
            <>
              <span aria-hidden="true">·</span>
              <span>Group Call</span>
            </>
          )}
        </div>
        <div className="px-3 py-1.5 rounded-xl bg-white/10 border border-white/15 text-xs font-mono text-sky-300 tabular-nums">
          SAS {call.sasCode}
        </div>
      </div>

      {/* Main voice / video viewport */}
      <div className="max-w-3xl w-full mx-auto flex-1 flex flex-col items-center justify-center my-6 relative">
        {call.mode === 'video' ? (
          <div className="relative w-full aspect-video max-h-[64vh] rounded-3xl overflow-hidden bg-[#10101A] border border-white/15 flex items-center justify-center shadow-2xl">
            {primaryRemoteStream ? (
              <video
                ref={remoteVideoRef}
                autoPlay
                playsInline
                muted={call.speakerMuted}
                className="w-full h-full object-cover"
              />
            ) : (
              <div className="flex flex-col items-center text-center px-4">
                <Identicon seed={call.peerSignPubB64} label={call.peerName} size={76} />
                <div className="mt-4 font-display text-xl font-semibold text-white">{call.peerName}</div>
                <div className="mt-1 text-xs text-slate-300">
                  {call.status === 'ringing_out' && 'Ringing... waiting for pickup'}
                  {call.status === 'ringing_in' && 'Incoming encrypted video call'}
                  {call.status === 'connecting' && 'Connecting encrypted media channel...'}
                  {call.status === 'active' && 'Connected (waiting for video feed)'}
                </div>
              </div>
            )}

            {call.localStream && call.cameraEnabled && (
              <video
                ref={localVideoRef}
                autoPlay
                playsInline
                muted
                className="absolute bottom-4 right-4 w-36 sm:w-44 aspect-video rounded-2xl object-cover border border-white/20 bg-black shadow-lg"
              />
            )}
          </div>
        ) : (
          <div className="flex flex-col items-center text-center">
            <motion.div
              animate={call.status === 'ringing_out' || call.status === 'ringing_in' ? { scale: [1, 1.04, 1] } : undefined}
              transition={{ repeat: Infinity, duration: 1.8, ease: 'easeInOut' }}
            >
              <Identicon seed={call.peerSignPubB64} label={call.peerName} size={96} />
            </motion.div>
            <h2 className="mt-5 font-display text-2xl font-semibold text-white">{call.peerName}</h2>
            <p className="mt-2 text-sm text-slate-300 font-mono tabular-nums">
              {call.status === 'ringing_out' && 'Ringing...'}
              {call.status === 'ringing_in' && 'Incoming encrypted voice call'}
              {call.status === 'connecting' && 'Connecting encrypted call...'}
              {call.status === 'active' && `${mins}:${secs}`}
            </p>
            <p className="mt-3 text-xs text-slate-400 max-w-xs">
              Compare <span className="font-mono text-sky-300">{call.sasCode}</span> out loud to double-check signaling integrity.
            </p>
          </div>
        )}

        {call.errorMessage && (
          <div className="mt-4 px-4 py-2 rounded-2xl bg-amber-500/15 border border-amber-500/30 text-xs text-amber-200">
            {call.errorMessage}
          </div>
        )}
      </div>

      {/* Bottom Call Controls */}
      <div className="max-w-md w-full mx-auto flex items-center justify-center gap-4 pb-2">
        {call.status === 'ringing_in' ? (
          <>
            <button
              type="button"
              onClick={onRejectIncoming}
              className="w-14 h-14 rounded-2xl bg-rose-600 hover:bg-rose-500 text-white flex items-center justify-center transition-all active:scale-95"
              aria-label="Decline call"
            >
              <PhoneOff className="w-6 h-6" />
            </button>
            <button
              type="button"
              onClick={onAcceptIncoming}
              className="w-14 h-14 rounded-2xl bg-emerald-600 hover:bg-emerald-500 text-white flex items-center justify-center transition-all active:scale-95"
              aria-label="Accept call"
            >
              <Phone className="w-6 h-6" />
            </button>
          </>
        ) : (
          <>
            <button
              type="button"
              onClick={onToggleMute}
              className={`w-12 h-12 rounded-2xl border flex items-center justify-center transition-colors ${
                call.muted
                  ? 'bg-rose-500/20 border-rose-500/40 text-rose-300'
                  : 'bg-white/10 border-white/15 text-slate-100 hover:bg-white/15'
              }`}
              aria-label={call.muted ? 'Unmute microphone' : 'Mute microphone'}
            >
              {call.muted ? <MicOff className="w-5 h-5" /> : <Mic className="w-5 h-5" />}
            </button>

            {call.mode === 'video' && (
              <button
                type="button"
                onClick={onToggleCamera}
                className={`w-12 h-12 rounded-2xl border flex items-center justify-center transition-colors ${
                  !call.cameraEnabled
                    ? 'bg-rose-500/20 border-rose-500/40 text-rose-300'
                    : 'bg-white/10 border-white/15 text-slate-100 hover:bg-white/15'
                }`}
                aria-label={call.cameraEnabled ? 'Disable camera' : 'Enable camera'}
              >
                {call.cameraEnabled ? <Video className="w-5 h-5" /> : <VideoOff className="w-5 h-5" />}
              </button>
            )}

            <button
              type="button"
              onClick={onToggleSpeaker}
              className={`w-12 h-12 rounded-2xl border flex items-center justify-center transition-colors ${
                call.speakerMuted
                  ? 'bg-amber-500/20 border-amber-500/40 text-amber-300'
                  : 'bg-white/10 border-white/15 text-slate-100 hover:bg-white/15'
              }`}
              aria-label={call.speakerMuted ? 'Unmute speaker' : 'Mute speaker'}
            >
              {call.speakerMuted ? <VolumeX className="w-5 h-5" /> : <Volume2 className="w-5 h-5" />}
            </button>

            <button
              type="button"
              onClick={onHangup}
              className="w-14 h-12 rounded-2xl bg-rose-600 hover:bg-rose-500 text-white flex items-center justify-center transition-all active:scale-95"
              aria-label="End call"
            >
              <PhoneOff className="w-5 h-5" />
            </button>
          </>
        )}
      </div>
    </motion.div>
  );
};
