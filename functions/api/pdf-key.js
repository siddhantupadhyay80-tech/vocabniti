const FIREBASE_PROJECT_ID = 'vocabniti';
const ADMIN_EMAIL = 'sachchidanandupadhyay215@gmail.com';
const JWK_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

function getCorsHeaders(request) {
  const origin = request.headers.get('Origin') || '';
  const allowed =
    origin === 'https://vocabniti.pages.dev' ||
    /^https:\/\/[a-z0-9-]+\.vocabniti\.pages\.dev$/i.test(origin) ||
    origin === 'https://vocabniti.web.app' ||
    origin === 'https://vocabniti.firebaseapp.com' ||
    origin === 'https://siddhantupadhyay80-tech.github.io';
  return {
    'Access-Control-Allow-Origin': allowed ? origin : 'https://vocabniti.pages.dev',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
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

async function verifyFirebaseIdToken(idToken) {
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

export async function onRequestOptions(context) {
  return new Response(null, { status: 204, headers: getCorsHeaders(context.request) });
}

export async function onRequestPost(context) {
  const cors = getCorsHeaders(context.request);
  try {
    const authHeader = context.request.headers.get('Authorization') || '';
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!match) {
      return Response.json({ error: 'Missing Authorization token' }, { status: 401, headers: cors });
    }
    const idToken = match[1].trim();
    const user = await verifyFirebaseIdToken(idToken);

    let authorized = user.emailLower === ADMIN_EMAIL;
    if (!authorized) {
      const fsUrl = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/pro_grants/${encodeURIComponent(user.emailLower)}`;
      const fsRes = await fetch(fsUrl, { headers: { Authorization: `Bearer ${idToken}` } });
      if (fsRes.ok) {
        const fsDoc = await fsRes.json();
        authorized = fsDoc?.fields?.active?.booleanValue === true;
      }
    }

    if (!authorized) {
      return Response.json({ error: 'Pro Pass active nahi hai.' }, { status: 403, headers: cors });
    }

    const cleanKey = String(context.env.PDF_AES_KEY || '').trim();
    if (!/^[A-Za-z0-9+/=]{44}$/.test(cleanKey)) {
      return Response.json({ error: 'PDF decryption key invalid or missing on server' }, { status: 500, headers: cors });
    }

    return Response.json(
      { keyB64: cleanKey },
      { headers: { ...cors, 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return Response.json({ error: err?.message || 'Unauthorized' }, { status: 401, headers: cors });
  }
}
