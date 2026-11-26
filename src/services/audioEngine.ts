/**
 * NEXUS OSINT - Gemini Neural Audio Engine & Text-to-Speech Controller
 * Uses ONLY server-side Gemini TTS with newest-to-oldest audio model fallback.
 * Browser window.speechSynthesis is completely removed.
 */

import { AudioModelInfo, PlatformSettings } from '../types/osint';
import { apiFetch } from './geminiService';

export type AudioPlaybackState = 'idle' | 'loading' | 'playing' | 'paused';

export interface AudioStatusMeta {
  usedModel?: string;
  errorMessage?: string | null;
}

export type AudioStateListener = (
  state: AudioPlaybackState,
  text: string,
  title: string,
  meta?: AudioStatusMeta
) => void;

const DEFAULT_GEMINI_TTS_MODEL = 'gemini-3.8-flash-lite-tts';

class AudioEngine {
  private audioContext: AudioContext | null = null;
  private currentAudio: HTMLAudioElement | null = null;
  private currentObjectUrl: string | null = null;
  private activeAbortController: AbortController | null = null;
  private playbackToken = 0;

  private playbackState: AudioPlaybackState = 'idle';
  private currentText: string = '';
  private currentTitle: string = '';
  private lastUsedModel: string = '';
  private lastError: string | null = null;
  private listeners: Set<AudioStateListener> = new Set();

  private audioModels: AudioModelInfo[] = [];
  private selectedModelId: string = DEFAULT_GEMINI_TTS_MODEL;
  private selectedVoiceId: string = 'Aoede';
  private speechRate: number = 1.0;
  private speechPitch: number = 1.0;
  private soundEffectsEnabled: boolean = true;

  public subscribe(listener: AudioStateListener) {
    this.listeners.add(listener);
    listener(this.playbackState, this.currentText, this.currentTitle, {
      usedModel: this.lastUsedModel || undefined,
      errorMessage: this.lastError,
    });
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notify() {
    const meta: AudioStatusMeta = {
      usedModel: this.lastUsedModel || undefined,
      errorMessage: this.lastError,
    };
    this.listeners.forEach((l) => l(this.playbackState, this.currentText, this.currentTitle, meta));
  }

  public clearError() {
    if (this.lastError) {
      this.lastError = null;
      this.notify();
    }
  }

  public updateSettings(settings: Partial<PlatformSettings>) {
    if (settings.audioModelId) {
      this.selectedModelId =
        settings.audioModelId === 'system-neural-speech'
          ? DEFAULT_GEMINI_TTS_MODEL
          : settings.audioModelId;
    }
    if (settings.voiceProfileId) this.selectedVoiceId = settings.voiceProfileId;
    if (typeof settings.speechRate === 'number') {
      this.speechRate = settings.speechRate;
      if (this.currentAudio) {
        this.currentAudio.playbackRate = Math.min(2.0, Math.max(0.5, this.speechRate));
      }
    }
    if (typeof settings.speechPitch === 'number') this.speechPitch = settings.speechPitch;
    if (typeof settings.soundEffectsEnabled === 'boolean') {
      this.soundEffectsEnabled = settings.soundEffectsEnabled;
    }
  }

  public setAudioModels(models: AudioModelInfo[]) {
    this.audioModels = models;
  }

  public getAudioModels(): AudioModelInfo[] {
    return this.audioModels;
  }

  public getSelectedModelId(): string {
    return this.selectedModelId;
  }

  public getSelectedVoiceId(): string {
    return this.selectedVoiceId;
  }

  public getPlaybackState(): AudioPlaybackState {
    return this.playbackState;
  }

  public getCurrentTitle(): string {
    return this.currentTitle;
  }

  public getCurrentText(): string {
    return this.currentText;
  }

  public getLastUsedModel(): string {
    return this.lastUsedModel;
  }

  public getLastError(): string | null {
    return this.lastError;
  }

  private sanitizeForSpeech(raw: string): string {
    return raw
      .replace(/```[\s\S]*?```/g, ' مقطع برمجي ')
      .replace(/`([^`]+)`/g, '$1')
      .replace(/\*\*([^*]+)\*\*/g, '$1')
      .replace(/\*([^*]+)\*/g, '$1')
      .replace(/#{1,6}\s?/g, '')
      .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
      .replace(/https?:\/\/[^\s)]+/g, ' رابط إلكتروني ')
      .replace(/[•\-\*]\s+/g, '')
      .replace(/[\u{1F300}-\u{1F9FF}]/gu, '')
      .replace(/\s+/g, ' ')
      .trim();
  }

  /**
   * Splits very long intelligence reports into natural sentence-bounded chunks (<= 1400 chars)
   * so Gemini TTS speaks the entire brief smoothly without hitting server truncation.
   */
  private splitIntoSpeechChunks(cleanText: string, maxChunkLen = 1400): string[] {
    if (cleanText.length <= maxChunkLen) return [cleanText];

    const sentences = cleanText.split(/(?<=[.!?؟۔\n])\s+/);
    const chunks: string[] = [];
    let current = '';

    for (const s of sentences) {
      const sentence = s.trim();
      if (!sentence) continue;

      if (sentence.length > maxChunkLen) {
        if (current) {
          chunks.push(current.trim());
          current = '';
        }
        for (let i = 0; i < sentence.length; i += maxChunkLen) {
          chunks.push(sentence.slice(i, i + maxChunkLen));
        }
        continue;
      }

      if ((current + ' ' + sentence).trim().length > maxChunkLen) {
        if (current) chunks.push(current.trim());
        current = sentence;
      } else {
        current = current ? `${current} ${sentence}` : sentence;
      }
    }

    if (current.trim()) chunks.push(current.trim());
    return chunks.length > 0 ? chunks : [cleanText.slice(0, maxChunkLen)];
  }

  private releaseCurrentAudio() {
    if (this.currentAudio) {
      this.currentAudio.onended = null;
      this.currentAudio.onerror = null;
      this.currentAudio.onpause = null;
      this.currentAudio.onplay = null;
      try {
        this.currentAudio.pause();
        this.currentAudio.removeAttribute('src');
        this.currentAudio.load();
      } catch {
        // ignore cleanup failure
      }
      this.currentAudio = null;
    }
    if (this.currentObjectUrl) {
      URL.revokeObjectURL(this.currentObjectUrl);
      this.currentObjectUrl = null;
    }
  }

  private async synthesizeChunk(
    chunkText: string,
    signal: AbortSignal
  ): Promise<{ blob: Blob; usedModel: string }> {
    const requestedModel =
      this.selectedModelId && this.selectedModelId !== 'system-neural-speech'
        ? this.selectedModelId
        : DEFAULT_GEMINI_TTS_MODEL;

    const resp = await apiFetch('/api/audio/tts', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        text: chunkText,
        model: requestedModel,
        voiceName: this.selectedVoiceId || 'Aoede',
        speechRate: this.speechRate,
      }),
      signal,
    });

    if (!resp.ok) {
      let errMsg = `فشل محرك Gemini TTS (${resp.status})`;
      try {
        const errData = await resp.json();
        if (errData?.error) errMsg = errData.error;
      } catch {
        // ignore JSON parse failure
      }
      throw new Error(errMsg);
    }

    const contentType = (resp.headers.get('Content-Type') || '').toLowerCase();
    if (contentType.includes('application/json')) {
      const data = await resp.json();
      if (!data?.success || !data?.audioBase64) {
        throw new Error(data?.error || 'أعاد خادم Gemini TTS استجابة صوتية فارغة.');
      }
      const binaryStr = atob(data.audioBase64);
      const bytes = new Uint8Array(binaryStr.length);
      for (let i = 0; i < binaryStr.length; i++) {
        bytes[i] = binaryStr.charCodeAt(i);
      }
      const mimeType = typeof data.mimeType === 'string' && data.mimeType ? data.mimeType : 'audio/wav';
      const blob = new Blob([bytes], { type: mimeType });
      if (blob.size < 64) {
        throw new Error('أعاد خادم Gemini TTS ملفاً صوتياً فارغاً.');
      }
      return {
        blob,
        usedModel: String(data.usedModel || requestedModel),
      };
    }

    const usedModel = resp.headers.get('X-TTS-Used-Model') || requestedModel;
    const blob = await resp.blob();
    if (!blob || blob.size < 64) {
      throw new Error('أعاد خادم Gemini TTS ملفاً صوتياً فارغاً.');
    }

    return { blob, usedModel };
  }

  private playAudioBlob(blob: Blob, token: number): Promise<void> {
    return new Promise((resolve, reject) => {
      if (token !== this.playbackToken) {
        resolve();
        return;
      }

      this.releaseCurrentAudio();

      const objectUrl = URL.createObjectURL(blob);
      this.currentObjectUrl = objectUrl;

      const audio = new Audio(objectUrl);
      audio.playbackRate = Math.min(2.0, Math.max(0.5, this.speechRate));
      this.currentAudio = audio;

      audio.onplay = () => {
        if (token !== this.playbackToken) return;
        this.playbackState = 'playing';
        this.notify();
      };

      audio.onpause = () => {
        if (token !== this.playbackToken) return;
        if (!audio.ended && this.playbackState === 'playing') {
          this.playbackState = 'paused';
          this.notify();
        }
      };

      audio.onended = () => {
        this.releaseCurrentAudio();
        resolve();
      };

      audio.onerror = () => {
        this.releaseCurrentAudio();
        reject(new Error('تعذر تشغيل البث الصوتي المُولَّد من Gemini TTS'));
      };

      audio.play().catch((err) => {
        this.releaseCurrentAudio();
        reject(
          new Error(
            err?.name === 'NotAllowedError'
              ? 'منع المتصفح التشغيل التلقائي للصوت — اضغط تشغيل يدوياً.'
              : err?.message || 'فشل تشغيل الصوت'
          )
        );
      });
    });
  }

  /**
   * Generates neural speech exclusively via server-side Gemini TTS (newest -> oldest model cascade).
   */
  public async speak(text: string, title: string = 'تقرير استخباري'): Promise<boolean> {
    if (this.currentText === text && this.playbackState === 'playing') {
      this.pause();
      return true;
    }
    if (this.currentText === text && this.playbackState === 'paused') {
      this.resume();
      return true;
    }

    this.stop();

    const clean = this.sanitizeForSpeech(text);
    if (!clean) return false;

    const token = ++this.playbackToken;
    const controller = new AbortController();
    this.activeAbortController = controller;

    this.currentText = text;
    this.currentTitle = title;
    this.lastError = null;
    this.playbackState = 'loading';
    this.playTacticalCue('start');
    this.notify();

    try {
      const chunks = this.splitIntoSpeechChunks(clean, 1400);
      let nextSynthPromise: Promise<{ blob: Blob; usedModel: string }> | null =
        this.synthesizeChunk(chunks[0], controller.signal);

      for (let i = 0; i < chunks.length; i++) {
        if (token !== this.playbackToken || controller.signal.aborted) {
          return false;
        }

        const { blob, usedModel } = await nextSynthPromise!;
        if (token !== this.playbackToken || controller.signal.aborted) {
          return false;
        }

        this.lastUsedModel = usedModel;

        // Pre-fetch next chunk while current chunk plays for seamless multi-paragraph narration
        if (i + 1 < chunks.length) {
          nextSynthPromise = this.synthesizeChunk(chunks[i + 1], controller.signal);
        } else {
          nextSynthPromise = null;
        }

        await this.playAudioBlob(blob, token);
      }

      if (token === this.playbackToken) {
        this.playbackState = 'idle';
        this.currentText = '';
        this.currentTitle = '';
        this.activeAbortController = null;
        this.playTacticalCue('end');
        this.notify();
      }
      return true;
    } catch (err: any) {
      if (err?.name === 'AbortError' || token !== this.playbackToken) {
        return false;
      }
      console.error('Gemini TTS playback error:', err);
      this.lastError = err?.message || 'تعذر توليد الصوت عبر Gemini TTS';
      this.playbackState = 'idle';
      this.currentText = '';
      this.currentTitle = '';
      this.activeAbortController = null;
      this.notify();
      return false;
    }
  }

  public pause() {
    if (this.currentAudio && this.playbackState === 'playing') {
      this.currentAudio.pause();
      this.playbackState = 'paused';
      this.notify();
    }
  }

  public resume() {
    if (this.currentAudio && this.playbackState === 'paused') {
      this.currentAudio.playbackRate = Math.min(2.0, Math.max(0.5, this.speechRate));
      void this.currentAudio.play().catch((err) => {
        this.lastError = err?.message || 'تعذر استئناف التشغيل الصوتي';
        this.stop();
      });
      this.playbackState = 'playing';
      this.notify();
    }
  }

  public stop() {
    this.playbackToken++;
    if (this.activeAbortController) {
      this.activeAbortController.abort();
      this.activeAbortController = null;
    }
    this.releaseCurrentAudio();
    this.playbackState = 'idle';
    this.currentText = '';
    this.currentTitle = '';
    this.notify();
  }

  // Synthesized acoustic tactical cues using Web Audio API (UI feedback tones only, not speech)
  public playTacticalCue(type: 'click' | 'radar' | 'alert' | 'start' | 'end' | 'copy') {
    if (!this.soundEffectsEnabled || typeof window === 'undefined') return;

    try {
      const AudioCtx = window.AudioContext || (window as any).webkitAudioContext;
      if (!AudioCtx) return;

      if (!this.audioContext || this.audioContext.state === 'closed') {
        this.audioContext = new AudioCtx();
      } else if (this.audioContext.state === 'suspended') {
        void this.audioContext.resume();
      }

      const ctx = this.audioContext;
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();

      osc.connect(gain);
      gain.connect(ctx.destination);

      if (type === 'click' || type === 'copy') {
        osc.type = 'sine';
        osc.frequency.setValueAtTime(800, now);
        osc.frequency.exponentialRampToValueAtTime(1200, now + 0.04);
        gain.gain.setValueAtTime(0.04, now);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.04);
        osc.start(now);
        osc.stop(now + 0.04);
      } else if (type === 'radar') {
        osc.type = 'triangle';
        osc.frequency.setValueAtTime(1200, now);
        osc.frequency.exponentialRampToValueAtTime(600, now + 0.12);
        gain.gain.setValueAtTime(0.05, now);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.12);
        osc.start(now);
        osc.stop(now + 0.12);
      } else if (type === 'alert') {
        osc.type = 'sawtooth';
        osc.frequency.setValueAtTime(440, now);
        osc.frequency.setValueAtTime(880, now + 0.08);
        gain.gain.setValueAtTime(0.06, now);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.2);
        osc.start(now);
        osc.stop(now + 0.2);
      } else if (type === 'start') {
        osc.type = 'sine';
        osc.frequency.setValueAtTime(520, now);
        osc.frequency.exponentialRampToValueAtTime(880, now + 0.09);
        gain.gain.setValueAtTime(0.04, now);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.1);
        osc.start(now);
        osc.stop(now + 0.1);
      } else if (type === 'end') {
        osc.type = 'sine';
        osc.frequency.setValueAtTime(740, now);
        osc.frequency.exponentialRampToValueAtTime(440, now + 0.08);
        gain.gain.setValueAtTime(0.03, now);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.09);
        osc.start(now);
        osc.stop(now + 0.09);
      }
    } catch {
      // AudioContext auto-play restriction gracefully ignored
    }
  }
}

export const audioEngine = new AudioEngine();
