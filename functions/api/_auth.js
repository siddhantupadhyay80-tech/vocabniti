export const FIREBASE_PROJECT_ID = 'vocabniti';
export const ADMIN_EMAIL = 'sachchidanandupadhyay215@gmail.com';
const JWK_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

export function isAllowedOrigin(origin) {
  return (
    origin === 'https://vocabniti.pages.dev' ||
    /^https:\/\/[a-z0-9-]+\.vocabniti\.pages\.dev$/i.test(origin) ||
    origin === 'https://siddhantupadhyay80-tech.github.io'
  );
}

export function getCorsHeaders(request, allowMethods = 'POST, OPTIONS') {
  const origin = request.headers.get('Origin') || '';
  return {
    'Access-Control-Allow-Origin': isAllowedOrigin(origin) ? origin : 'https://vocabniti.pages.dev',
    'Access-Control-Allow-Methods': allowMethods,
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    Vary: 'Origin'
  };
}

function base64UrlToUint8Array(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function decodeJwtPart(part) {
  const bytes = base64UrlToUint8Array(part);
  return JSON.parse(new TextDecoder().decode(bytes));
}

export async function verifyFirebaseIdToken(idToken) {
  const parts = String(idToken || '').split('.');
  if (parts.length !== 3) throw new Error('Invalid token format');

  const header = decodeJwtPart(parts[0]);
  const payload = decodeJwtPart(parts[1]);
  const nowSec = Math.floor(Date.now() / 1000);

  if (header.alg !== 'RS256' || !header.kid) throw new Error('Invalid token header');
  if (payload.aud !== FIREBASE_PROJECT_ID) throw new Error('Invalid audience');
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) throw new Error('Invalid issuer');
  if (!payload.sub || typeof payload.exp !== 'number' || payload.exp <= nowSec) throw new Error('Token expired');
  if (typeof payload.iat === 'number' && payload.iat > nowSec + 300) throw new Error('Invalid iat');
  if (!payload.email || payload.email_verified !== true) throw new Error('Email not verified');

  const jwkRes = await fetch(JWK_URL, { cf: { cacheTtl: 3600, cacheEverything: true } });
  if (!jwkRes.ok) throw new Error('Unable to fetch public verification keys');
  const jwkSet = await jwkRes.json();
  const keyData = (jwkSet.keys || []).find((k) => k.kid === header.kid);
  if (!keyData) throw new Error('Unknown signing key');

  const cryptoKey = await crypto.subtle.importKey(
    'jwk',
    keyData,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );

  const signedData = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const sigBytes = base64UrlToUint8Array(parts[2]);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, sigBytes, signedData);
  if (!ok) throw new Error('Invalid token signature');

  return { uid: payload.sub, emailLower: String(payload.email).trim().toLowerCase() };
}

export async function requireFirebaseUser(request) {
  const authHeader = request.headers.get('Authorization') || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    throw new Error('Missing Authorization token');
  }
  const idToken = match[1].trim();
  const user = await verifyFirebaseIdToken(idToken);
  return { ...user, idToken };
}
