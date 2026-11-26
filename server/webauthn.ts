import crypto from 'crypto';
import type { Request } from 'express';

export interface ParsedAttestationCredential {
  fmt: string;
  rpIdHash: Buffer;
  flags: number;
  signCount: number;
  aaguid: string;
  credentialId: Buffer;
  credentialIdB64Url: string;
  alg: number;
  publicKeyJwk: crypto.JsonWebKey;
}

export interface ParsedAuthenticatorAssertionData {
  rpIdHash: Buffer;
  flags: number;
  userPresent: boolean;
  userVerified: boolean;
  signCount: number;
}

/**
 * Minimal, strict RFC 8949 CBOR decoder tailored for WebAuthn attestationObject & COSE keys.
 * Enforces bounds checking and recursion depth limit.
 */
function decodeCborItem(
  buf: Buffer,
  offset: number,
  depth = 0
): { value: any; nextOffset: number } {
  if (depth > 12) {
    throw new Error('CBOR nesting depth exceeded');
  }
  if (offset >= buf.length) {
    throw new Error('Unexpected end of CBOR buffer');
  }

  const initialByte = buf[offset];
  const majorType = initialByte >> 5;
  const additionalInfo = initialByte & 0x1f;
  let pos = offset + 1;

  const readUint = (info: number): number => {
    if (info < 24) return info;
    if (info === 24) {
      if (pos + 1 > buf.length) throw new Error('CBOR truncated uint8');
      const v = buf[pos];
      pos += 1;
      return v;
    }
    if (info === 25) {
      if (pos + 2 > buf.length) throw new Error('CBOR truncated uint16');
      const v = buf.readUInt16BE(pos);
      pos += 2;
      return v;
    }
    if (info === 26) {
      if (pos + 4 > buf.length) throw new Error('CBOR truncated uint32');
      const v = buf.readUInt32BE(pos);
      pos += 4;
      return v;
    }
    if (info === 27) {
      if (pos + 8 > buf.length) throw new Error('CBOR truncated uint64');
      const big = buf.readBigUInt64BE(pos);
      pos += 8;
      return Number(big);
    }
    throw new Error(`Unsupported CBOR additionalInfo: ${info}`);
  };

  switch (majorType) {
    case 0: {
      // Unsigned integer
      const num = readUint(additionalInfo);
      return { value: num, nextOffset: pos };
    }
    case 1: {
      // Negative integer (-1 - n)
      const num = readUint(additionalInfo);
      return { value: -1 - num, nextOffset: pos };
    }
    case 2: {
      // Byte string
      const len = readUint(additionalInfo);
      if (pos + len > buf.length) throw new Error('CBOR truncated byte string');
      const slice = Buffer.from(buf.subarray(pos, pos + len));
      return { value: slice, nextOffset: pos + len };
    }
    case 3: {
      // UTF-8 text string
      const len = readUint(additionalInfo);
      if (pos + len > buf.length) throw new Error('CBOR truncated text string');
      const str = buf.subarray(pos, pos + len).toString('utf8');
      return { value: str, nextOffset: pos + len };
    }
    case 4: {
      // Array
      const len = readUint(additionalInfo);
      if (len > 256) throw new Error('CBOR array too large');
      const arr: any[] = [];
      for (let i = 0; i < len; i++) {
        const item = decodeCborItem(buf, pos, depth + 1);
        arr.push(item.value);
        pos = item.nextOffset;
      }
      return { value: arr, nextOffset: pos };
    }
    case 5: {
      // Map
      const len = readUint(additionalInfo);
      if (len > 128) throw new Error('CBOR map too large');
      const mapObj: Record<string, any> = {};
      for (let i = 0; i < len; i++) {
        const keyItem = decodeCborItem(buf, pos, depth + 1);
        pos = keyItem.nextOffset;
        const valItem = decodeCborItem(buf, pos, depth + 1);
        pos = valItem.nextOffset;
        mapObj[String(keyItem.value)] = valItem.value;
      }
      return { value: mapObj, nextOffset: pos };
    }
    case 6: {
      // Semantic tag
      readUint(additionalInfo);
      return decodeCborItem(buf, pos, depth + 1);
    }
    case 7: {
      // Simple values / booleans / null
      if (additionalInfo === 20) return { value: false, nextOffset: pos };
      if (additionalInfo === 21) return { value: true, nextOffset: pos };
      if (additionalInfo === 22) return { value: null, nextOffset: pos };
      if (additionalInfo === 23) return { value: undefined, nextOffset: pos };
      if (additionalInfo === 25) {
        pos += 2;
        return { value: 0, nextOffset: pos };
      }
      if (additionalInfo === 26) {
        if (pos + 4 > buf.length) throw new Error('CBOR truncated float32');
        const f = buf.readFloatBE(pos);
        return { value: f, nextOffset: pos + 4 };
      }
      if (additionalInfo === 27) {
        if (pos + 8 > buf.length) throw new Error('CBOR truncated float64');
        const d = buf.readDoubleBE(pos);
        return { value: d, nextOffset: pos + 8 };
      }
      throw new Error(`Unsupported CBOR simple value: ${additionalInfo}`);
    }
    default:
      throw new Error(`Unknown CBOR major type: ${majorType}`);
  }
}

export function decodeCbor(buf: Buffer): any {
  const { value } = decodeCborItem(buf, 0, 0);
  return value;
}

function coseKeyToJwk(coseMap: Record<string, any>): {
  alg: number;
  jwk: crypto.JsonWebKey;
} {
  const kty = Number(coseMap['1']);
  const alg = Number(coseMap['3']);

  // EC2 (P-256 / ES256)
  if (kty === 2 && alg === -7) {
    const crv = Number(coseMap['-1']);
    const x = coseMap['-2'];
    const y = coseMap['-3'];
    if (crv !== 1 || !Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) {
      throw new Error('Unsupported EC2 COSE key parameters (expected P-256)');
    }
    const jwk: crypto.JsonWebKey = {
      kty: 'EC',
      crv: 'P-256',
      x: x.toString('base64url'),
      y: y.toString('base64url'),
    };
    // Validate key can actually be imported by Node crypto
    crypto.createPublicKey({ key: jwk, format: 'jwk' });
    return { alg, jwk };
  }

  // OKP (Ed25519 / EdDSA)
  if (kty === 1 && alg === -8) {
    const crv = Number(coseMap['-1']);
    const x = coseMap['-2'];
    if (crv !== 6 || !Buffer.isBuffer(x) || x.length !== 32) {
      throw new Error('Unsupported OKP COSE key parameters (expected Ed25519)');
    }
    const jwk: crypto.JsonWebKey = {
      kty: 'OKP',
      crv: 'Ed25519',
      x: x.toString('base64url'),
    };
    crypto.createPublicKey({ key: jwk, format: 'jwk' });
    return { alg, jwk };
  }

  // RSA (RS256)
  if (kty === 3 && alg === -257) {
    const n = coseMap['-1'];
    const e = coseMap['-2'];
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e) || n.length < 128) {
      throw new Error('Unsupported RSA COSE key parameters');
    }
    const jwk: crypto.JsonWebKey = {
      kty: 'RSA',
      n: n.toString('base64url'),
      e: e.toString('base64url'),
    };
    crypto.createPublicKey({ key: jwk, format: 'jwk' });
    return { alg, jwk };
  }

  throw new Error(`Unsupported WebAuthn key algorithm (kty=${kty}, alg=${alg})`);
}

export function parseAttestationObject(attestationObjectB64Url: string): ParsedAttestationCredential {
  const attBuf = Buffer.from(attestationObjectB64Url, 'base64url');
  if (attBuf.length === 0 || attBuf.length > 32_768) {
    throw new Error('Invalid attestationObject payload size');
  }

  const decoded = decodeCbor(attBuf);
  if (!decoded || typeof decoded !== 'object' || !Buffer.isBuffer(decoded.authData)) {
    throw new Error('Malformed WebAuthn attestationObject');
  }

  const authData: Buffer = decoded.authData;
  if (authData.length < 55) {
    throw new Error('Authenticator data too short for attested credential');
  }

  const rpIdHash = Buffer.from(authData.subarray(0, 32));
  const flags = authData[32];
  const signCount = authData.readUInt32BE(33);

  const hasAttestedCred = (flags & 0x40) !== 0;
  if (!hasAttestedCred) {
    throw new Error('Attested credential data flag missing');
  }

  const aaguid = Buffer.from(authData.subarray(37, 53)).toString('hex');
  const credIdLen = authData.readUInt16BE(53);
  if (credIdLen === 0 || credIdLen > 1024 || 55 + credIdLen >= authData.length) {
    throw new Error('Invalid credentialId length in authData');
  }

  const credentialId = Buffer.from(authData.subarray(55, 55 + credIdLen));
  const coseKeyBytes = authData.subarray(55 + credIdLen);
  const coseMap = decodeCbor(Buffer.from(coseKeyBytes));
  if (!coseMap || typeof coseMap !== 'object') {
    throw new Error('Malformed COSE public key');
  }

  const { alg, jwk } = coseKeyToJwk(coseMap);

  return {
    fmt: String(decoded.fmt || 'none'),
    rpIdHash,
    flags,
    signCount,
    aaguid,
    credentialId,
    credentialIdB64Url: credentialId.toString('base64url'),
    alg,
    publicKeyJwk: jwk,
  };
}

export function parseAuthenticatorData(authDataBuf: Buffer): ParsedAuthenticatorAssertionData {
  if (authDataBuf.length < 37) {
    throw new Error('Authenticator assertion data too short');
  }
  const rpIdHash = Buffer.from(authDataBuf.subarray(0, 32));
  const flags = authDataBuf[32];
  const signCount = authDataBuf.readUInt32BE(33);
  return {
    rpIdHash,
    flags,
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    signCount,
  };
}

export function parseAndValidateClientData(params: {
  clientDataB64Url: string;
  expectedType: 'webauthn.create' | 'webauthn.get';
  expectedChallenge: string;
  expectedOrigin: string;
}): { clientDataBuf: Buffer; origin: string } {
  const clientDataBuf = Buffer.from(params.clientDataB64Url, 'base64url');
  if (clientDataBuf.length === 0 || clientDataBuf.length > 8192) {
    throw new Error('Invalid clientDataJSON length');
  }

  let parsed: any;
  try {
    parsed = JSON.parse(clientDataBuf.toString('utf8'));
  } catch {
    throw new Error('Invalid clientDataJSON syntax');
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Malformed clientDataJSON object');
  }

  if (parsed.type !== params.expectedType) {
    throw new Error(`Unexpected WebAuthn ceremony type: ${String(parsed.type)}`);
  }

  const receivedChallenge = typeof parsed.challenge === 'string' ? parsed.challenge : '';
  const a = Buffer.from(receivedChallenge, 'utf8');
  const b = Buffer.from(params.expectedChallenge, 'utf8');
  if (a.length === 0 || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new Error('WebAuthn challenge mismatch');
  }

  const receivedOrigin = typeof parsed.origin === 'string' ? parsed.origin.trim() : '';
  if (!receivedOrigin) {
    throw new Error('Missing origin in clientDataJSON');
  }

  // Strict origin verification (exact match against expectedOrigin, ignoring optional trailing slash)
  const normReceived = receivedOrigin.replace(/\/+$/, '').toLowerCase();
  const normExpected = params.expectedOrigin.replace(/\/+$/, '').toLowerCase();
  if (normReceived !== normExpected) {
    throw new Error('WebAuthn origin mismatch');
  }

  return { clientDataBuf, origin: receivedOrigin };
}

export function verifyRpIdHash(rpIdHash: Buffer, rpId: string): boolean {
  const expectedHash = crypto.createHash('sha256').update(rpId, 'utf8').digest();
  if (rpIdHash.length !== expectedHash.length) return false;
  return crypto.timingSafeEqual(rpIdHash, expectedHash);
}

export function verifyWebAuthnSignature(params: {
  alg: number;
  publicKeyJwk: crypto.JsonWebKey;
  authenticatorDataBuf: Buffer;
  clientDataBuf: Buffer;
  signatureBuf: Buffer;
}): boolean {
  try {
    const publicKey = crypto.createPublicKey({ key: params.publicKeyJwk, format: 'jwk' });
    const clientDataHash = crypto.createHash('sha256').update(params.clientDataBuf).digest();
    const signedData = Buffer.concat([params.authenticatorDataBuf, clientDataHash]);

    if (params.alg === -8) {
      return crypto.verify(null, signedData, publicKey, params.signatureBuf);
    }

    if (params.alg === -7 || params.alg === -257) {
      return crypto.verify('sha256', signedData, publicKey, params.signatureBuf);
    }

    return false;
  } catch {
    return false;
  }
}

export function resolveWebAuthnRpAndOrigin(req: Request): {
  rpId: string;
  expectedOrigin: string;
} {
  const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  const forwardedHost = String(req.headers['x-forwarded-host'] || '')
    .split(',')[0]
    .trim();
  const hostHeader = String(forwardedHost || req.headers.host || 'localhost:3000').trim();
  const hostHostname = hostHeader.split(':')[0].replace(/[^a-zA-Z0-9.-]/g, '').toLowerCase() || 'localhost';

  if (rawOrigin) {
    try {
      const originUrl = new URL(rawOrigin);
      const originHostname = originUrl.hostname.toLowerCase();
      if (originHostname === hostHostname) {
        return {
          rpId: originHostname,
          expectedOrigin: `${originUrl.protocol}//${originUrl.host}`,
        };
      }
    } catch {
      // ignore invalid Origin URL
    }
  }

  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  const isLocal = hostHostname === 'localhost' || hostHostname === '127.0.0.1';
  const proto = req.secure || forwardedProto.includes('https') || !isLocal ? 'https' : 'http';
  return {
    rpId: hostHostname,
    expectedOrigin: `${proto}://${hostHeader}`,
  };
}
