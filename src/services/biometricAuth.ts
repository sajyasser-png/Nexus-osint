import { BiometricCredentialSummary } from '../types/osint';
import { genai } from './geminiService';

export interface BiometricSupportStatus {
  supported: boolean;
  platformAvailable: boolean;
  suggestedLabel: string;
  reasonAr?: string;
  reasonEn?: string;
}

function uint8ArrayToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function bufferToBase64Url(buf: ArrayBuffer): string {
  return uint8ArrayToBase64Url(new Uint8Array(buf));
}

function base64UrlToUint8Array(b64url: string): Uint8Array {
  const padLen = (4 - (b64url.length % 4)) % 4;
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function detectFriendlyDeviceLabel(): string {
  if (typeof navigator === 'undefined') return 'Platform Biometric';
  const ua = navigator.userAgent || '';
  if (/iPhone|iPad/i.test(ua)) return 'iPhone / iPad Face ID or Touch ID';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'Mac Touch ID';
  if (/Android/i.test(ua)) return 'Android Fingerprint / Face Unlock';
  if (/Windows/i.test(ua)) return 'Windows Hello Biometric';
  if (/Linux/i.test(ua)) return 'Linux Device Passkey';
  return 'Device Biometric';
}

export async function detectBiometricSupport(): Promise<BiometricSupportStatus> {
  const suggestedLabel = detectFriendlyDeviceLabel();

  if (typeof window === 'undefined' || !window.isSecureContext) {
    return {
      supported: false,
      platformAvailable: false,
      suggestedLabel,
      reasonAr: 'يتطلب WebAuthn سياقاً آمناً (HTTPS أو localhost).',
      reasonEn: 'WebAuthn requires a secure context (HTTPS or localhost).',
    };
  }

  if (
    typeof window.PublicKeyCredential === 'undefined' ||
    !navigator.credentials ||
    typeof navigator.credentials.create !== 'function' ||
    typeof navigator.credentials.get !== 'function'
  ) {
    return {
      supported: false,
      platformAvailable: false,
      suggestedLabel,
      reasonAr: 'المتصفح الحالي لا يدعم واجهة Web Authentication API.',
      reasonEn: 'Current browser does not support Web Authentication API.',
    };
  }

  try {
    const fn = window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable;
    const platformAvailable = typeof fn === 'function' ? await fn.call(window.PublicKeyCredential) : false;
    if (!platformAvailable) {
      return {
        supported: true,
        platformAvailable: false,
        suggestedLabel,
        reasonAr:
          'لم يُكتشف مستشعر بصمة أو Face ID / Windows Hello مفعّل على هذا الجهاز، أو أن الإطار المضمّن يقيّد الوصول.',
        reasonEn:
          'No platform biometric authenticator (Touch ID / Face ID / Windows Hello) is active on this device or frame.',
      };
    }

    return {
      supported: true,
      platformAvailable: true,
      suggestedLabel,
    };
  } catch {
    return {
      supported: true,
      platformAvailable: false,
      suggestedLabel,
      reasonAr: 'تعذر فحص توفر المستشعر الحيوي في هذا الإطار.',
      reasonEn: 'Could not query platform biometric availability in this context.',
    };
  }
}

function mapWebAuthnError(err: any): { errorAr: string; errorEn: string; retryAfterMs?: number } {
  if (typeof err?.retryAfterMs === 'number' && err.retryAfterMs > 0) {
    return {
      errorAr: err.message,
      errorEn: err.errorEn || err.message,
      retryAfterMs: err.retryAfterMs,
    };
  }

  const name = String(err?.name || '');
  const msg = String(err?.message || '');

  if (name === 'NotAllowedError') {
    if (msg.toLowerCase().includes('feature is not enabled') || msg.toLowerCase().includes('permissions policy')) {
      return {
        errorAr:
          'المتصفح منع استخدام WebAuthn داخل هذا الإطار المضمّن. افتح التطبيق في نافذة مستقلة لاستخدام البصمة.',
        errorEn:
          'WebAuthn is blocked inside this embedded frame by browser permissions policy. Open in a standalone tab.',
      };
    }
    return {
      errorAr: 'تم إلغاء عملية التحقق بالبصمة أو انتهت مهلتها.',
      errorEn: 'Biometric prompt was cancelled or timed out.',
    };
  }

  if (name === 'InvalidStateError') {
    return {
      errorAr: 'هذا الجهاز أو المستشعر الحيوي مسجل بالفعل.',
      errorEn: 'This biometric authenticator is already registered.',
    };
  }

  if (name === 'SecurityError') {
    return {
      errorAr: 'قيود أمنية في النطاق أو الإطار تمنع تشغيل WebAuthn هنا.',
      errorEn: 'Security policy in this origin/frame prevents WebAuthn.',
    };
  }

  if (name === 'NotSupportedError') {
    return {
      errorAr: 'خوارزمية التحقق الحيوي غير مدعومة على هذا الجهاز.',
      errorEn: 'Biometric algorithm is not supported on this device.',
    };
  }

  return {
    errorAr: err?.message || 'حدث خطأ أثناء التحقق الحيوي.',
    errorEn: err?.errorEn || err?.message || 'Biometric authentication failed.',
  };
}

export async function enrollBiometricPasskey(label?: string): Promise<{
  hasBiometric: boolean;
  biometricCount: number;
  credentials: BiometricCredentialSummary[];
}> {
  const chosenLabel = (label || '').trim() || detectFriendlyDeviceLabel();
  const options = await genai.beginBiometricRegistration(chosenLabel);

  const publicKey: PublicKeyCredentialCreationOptions = {
    challenge: base64UrlToUint8Array(options.challenge) as BufferSource,
    rp: options.rp,
    user: {
      id: base64UrlToUint8Array(options.user.id) as BufferSource,
      name: options.user.name,
      displayName: options.user.displayName,
    },
    pubKeyCredParams: options.pubKeyCredParams,
    excludeCredentials: (options.excludeCredentials || []).map((c: any) => ({
      id: base64UrlToUint8Array(c.id) as BufferSource,
      type: 'public-key' as const,
    })),
    authenticatorSelection: options.authenticatorSelection,
    timeout: options.timeout || 60000,
    attestation: options.attestation || 'none',
  };

  let credential: Credential | null = null;
  try {
    credential = await navigator.credentials.create({ publicKey });
  } catch (err: any) {
    const mapped = mapWebAuthnError(err);
    const wrapped: any = new Error(mapped.errorAr);
    wrapped.errorEn = mapped.errorEn;
    throw wrapped;
  }

  if (!credential || credential.type !== 'public-key') {
    const wrapped: any = new Error('لم يُرجع المتصفح مفتاحاً حيوياً صالحاً.');
    wrapped.errorEn = 'Browser did not return a valid public-key credential.';
    throw wrapped;
  }

  const pkCred = credential as PublicKeyCredential;
  const attResp = pkCred.response as AuthenticatorAttestationResponse;

  return await genai.finishBiometricRegistration({
    id: bufferToBase64Url(pkCred.rawId),
    clientDataJSON: bufferToBase64Url(attResp.clientDataJSON),
    attestationObject: bufferToBase64Url(attResp.attestationObject),
    label: chosenLabel,
  });
}

export async function verifyBiometricPasskeyUnlock(): Promise<{ unlocked: boolean }> {
  const options = await genai.beginBiometricAuthentication();

  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToUint8Array(options.challenge) as BufferSource,
    rpId: options.rpId,
    allowCredentials: (options.allowCredentials || []).map((c: any) => ({
      id: base64UrlToUint8Array(c.id) as BufferSource,
      type: 'public-key' as const,
    })),
    userVerification: options.userVerification || 'required',
    timeout: options.timeout || 60000,
  };

  let assertion: Credential | null = null;
  try {
    assertion = await navigator.credentials.get({ publicKey });
  } catch (err: any) {
    const mapped = mapWebAuthnError(err);
    const wrapped: any = new Error(mapped.errorAr);
    wrapped.errorEn = mapped.errorEn;
    if (mapped.retryAfterMs) wrapped.retryAfterMs = mapped.retryAfterMs;
    throw wrapped;
  }

  if (!assertion || assertion.type !== 'public-key') {
    const wrapped: any = new Error('تعذر استلام توقيع التحقق الحيوي.');
    wrapped.errorEn = 'No valid biometric assertion received.';
    throw wrapped;
  }

  const pkAssertion = assertion as PublicKeyCredential;
  const authResp = pkAssertion.response as AuthenticatorAssertionResponse;

  return await genai.finishBiometricAuthentication({
    credentialId: bufferToBase64Url(pkAssertion.rawId),
    clientDataJSON: bufferToBase64Url(authResp.clientDataJSON),
    authenticatorData: bufferToBase64Url(authResp.authenticatorData),
    signature: bufferToBase64Url(authResp.signature),
  });
}
