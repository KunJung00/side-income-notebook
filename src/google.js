// ตรวจ ID token จาก Google Sign-In ด้วย WebCrypto (ไม่ต้องใช้ client secret)
const CERTS = 'https://www.googleapis.com/oauth2/v3/certs';
const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const json = (s) => JSON.parse(new TextDecoder().decode(bytes(s)));

export const allowedEmails = (env) =>
  String(env.ALLOWED_EMAIL || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);

// คืน true เมื่อ token ถูกต้องทุกข้อ และอีเมลอยู่ในรายชื่อที่อนุญาต
export async function verifyGoogleToken(token, env, nonce) {
  try {
    const [h, p, s, extra] = String(token).split('.');
    if (!s || extra !== undefined) return false;
    const head = json(h), claim = json(p);
    if (head.alg !== 'RS256') return false;

    const res = await fetch(CERTS, { cf: { cacheTtl: 3600, cacheEverything: true } });
    if (!res.ok) return false;
    const jwk = (await res.json()).keys.find((k) => k.kid === head.kid);
    if (!jwk) return false;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    if (!(await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, bytes(s), new TextEncoder().encode(h + '.' + p)))) return false;

    return (claim.iss === 'https://accounts.google.com' || claim.iss === 'accounts.google.com')
      && claim.aud === env.GOOGLE_CLIENT_ID
      && claim.exp > Date.now() / 1000
      && claim.nonce === nonce
      && claim.email_verified === true
      && allowedEmails(env).includes(String(claim.email).toLowerCase());
  } catch { return false; }
}
