import React, { useState, useEffect } from 'react';
import { Copy, Check, Share2, Volume2, Pause, RefreshCw } from 'lucide-react';
import { audioEngine, AudioPlaybackState } from '../services/audioEngine';

interface ActionToolbarProps {
  content: string;
  title?: string;
  lang?: 'ar' | 'en';
  size?: 'sm' | 'md';
  className?: string;
}

export const ActionToolbar: React.FC<ActionToolbarProps> = ({
  content,
  title = 'تقرير OSINT',
  lang = 'ar',
  size = 'sm',
  className = '',
}) => {
  const isAr = lang === 'ar';
  const [copied, setCopied] = useState<boolean>(false);
  const [shared, setShared] = useState<boolean>(false);
  const [playbackState, setPlaybackState] = useState<AudioPlaybackState>('idle');
  const [isCurrentAudio, setIsCurrentAudio] = useState<boolean>(false);

  useEffect(() => {
    const unsubscribe = audioEngine.subscribe((state, currentText) => {
      setPlaybackState(state);
      setIsCurrentAudio(currentText === content);
    });
    return unsubscribe;
  }, [content]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(content);
      audioEngine.playTacticalCue('copy');
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = content;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const handleShare = async () => {
    audioEngine.playTacticalCue('click');
    if (typeof navigator !== 'undefined' && navigator.share) {
      try {
        await navigator.share({
          title: `NEXUS OSINT - ${title}`,
          text: content,
          url: window.location.href,
        });
        setShared(true);
        setTimeout(() => setShared(false), 2000);
        return;
      } catch (e: any) {
        if (e.name !== 'AbortError') {
          handleCopy();
        }
      }
    } else {
      handleCopy();
      setShared(true);
      setTimeout(() => setShared(false), 2000);
    }
  };

  const handleSpeak = () => {
    if (isCurrentAudio && playbackState === 'loading') {
      audioEngine.stop();
    } else if (isCurrentAudio && playbackState === 'playing') {
      audioEngine.pause();
    } else if (isCurrentAudio && playbackState === 'paused') {
      audioEngine.resume();
    } else {
      void audioEngine.speak(content, title);
    }
  };

  const isLoadingAudio = isCurrentAudio && playbackState === 'loading';
  const isReading = isCurrentAudio && playbackState === 'playing';
  const isPaused = isCurrentAudio && playbackState === 'paused';

  const btnClass =
    size === 'sm'
      ? 'h-6 px-2 text-[11px] gap-1'
      : 'h-7 px-2.5 text-xs gap-1.5';
  const iconSize = 'w-3 h-3';

  return (
    <div className={`inline-flex items-center gap-0.5 ${className}`}>
      <button
        type="button"
        onClick={handleSpeak}
        title={
          isLoadingAudio
            ? isAr
              ? 'إلغاء التوليد'
              : 'Cancel synthesis'
            : isReading
            ? isAr
              ? 'إيقاف مؤقت'
              : 'Pause'
            : isAr
            ? 'قراءة بصوت Gemini'
            : 'Read Aloud (Gemini TTS)'
        }
        className={`inline-flex items-center ${btnClass} font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
          isLoadingAudio || isReading
            ? 'bg-amber-500/15 text-amber-300'
            : isPaused
            ? 'bg-slate-800 text-amber-400'
            : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/80'
        }`}
      >
        {isLoadingAudio ? (
          <RefreshCw className={`${iconSize} animate-spin`} />
        ) : isReading ? (
          <Pause className={iconSize} />
        ) : (
          <Volume2 className={iconSize} />
        )}
        <span>
          {isLoadingAudio
            ? isAr
              ? 'جاري التوليد...'
              : 'Generating...'
            : isReading
            ? isAr
              ? 'إيقاف مؤقت'
              : 'Pause'
            : isPaused
            ? isAr
              ? 'استئناف'
              : 'Resume'
            : isAr
            ? 'قراءة'
            : 'Read'}
        </span>
      </button>

      <button
        type="button"
        onClick={handleCopy}
        title={isAr ? 'نسخ' : 'Copy'}
        className={`inline-flex items-center ${btnClass} font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
          copied
            ? 'bg-emerald-500/15 text-emerald-400'
            : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/80'
        }`}
      >
        {copied ? <Check className={iconSize} /> : <Copy className={iconSize} />}
        <span>{copied ? (isAr ? 'نُسخ' : 'Copied') : (isAr ? 'نسخ' : 'Copy')}</span>
      </button>

      <button
        type="button"
        onClick={handleShare}
        title={isAr ? 'مشاركة' : 'Share'}
        className={`inline-flex items-center ${btnClass} font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
          shared
            ? 'bg-cyan-500/15 text-cyan-400'
            : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/80'
        }`}
      >
        <Share2 className={iconSize} />
        <span>{shared ? (isAr ? 'تمت المشاركة' : 'Shared') : (isAr ? 'مشاركة' : 'Share')}</span>
      </button>
    </div>
  );
};
