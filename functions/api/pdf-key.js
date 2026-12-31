import {
  ADMIN_EMAIL,
  FIREBASE_PROJECT_ID,
  getCorsHeaders,
  requireFirebaseUser
} from './_auth.js';

export async function onRequestOptions(context) {
  return new Response(null, { status: 204, headers: getCorsHeaders(context.request, 'POST, OPTIONS') });
}

export async function onRequestPost(context) {
  const cors = getCorsHeaders(context.request, 'POST, OPTIONS');
  try {
    const user = await requireFirebaseUser(context.request);

    let authorized = user.emailLower === ADMIN_EMAIL;
    if (!authorized) {
      const fsUrl = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/pro_grants/${encodeURIComponent(user.emailLower)}`;
      const fsRes = await fetch(fsUrl, { headers: { Authorization: `Bearer ${user.idToken}` } });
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
