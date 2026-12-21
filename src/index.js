// สมุดรายได้เสริม: ซิงก์ข้อมูลด้วย KV ปลดล็อกด้วย Passkey (WebAuthn) หรืออีเมล+รหัสผ่าน แล้วใช้ session cookie
// หน้าเว็บ (public/) เปิดได้ทุกคนแต่ไม่มีข้อมูล ส่วน /api/* ทั้งหมดอยู่หลังการล็อกอิน
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';

const MAX_BYTES = 20 * 1024 * 1024;
const SESSION_TTL = 30 * 24 * 3600;
const COOKIE = '__Host-sid';

const reply = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  });

// ---------- helpers ----------
const enc = new TextEncoder();
const toB64u = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const randomToken = (n = 32) => toB64u(crypto.getRandomValues(new Uint8Array(n)));
const sha256hex = async (s) =>
  [...new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s)))].map((b) => b.toString(16).padStart(2, '0')).join('');

async function same(a, b) { // เทียบผ่าน hash ทุกไบต์เสมอ
  if (!a || !b) return false;
  const [x, y] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(a)), crypto.subtle.digest('SHA-256', enc.encode(b))]);
  const p = new Uint8Array(x), q = new Uint8Array(y);
  let d = 0;
  for (let i = 0; i < p.length; i++) d |= p[i] ^ q[i];
  return d === 0;
}

const getCreds = async (env) => (await env.KV.get('creds', 'json')) || [];

function cookieOf(request, name) {
  for (const part of (request.headers.get('cookie') || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return '';
}

async function hasSession(request, env) {
  const t = cookieOf(request, COOKIE);
  return !!t && !!(await env.KV.get('sess:' + (await sha256hex(t))));
}

async function startSession(env) {
  const t = randomToken();
  await env.KV.put('sess:' + (await sha256hex(t)), '1', { expirationTtl: SESSION_TTL });
  return `${COOKIE}=${t}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL}`;
}

async function saveChallenge(env, challenge, kind) {
  const cid = randomToken(16);
  await env.KV.put('chal:' + cid, JSON.stringify({ challenge, kind }), { expirationTtl: 120 });
  return cid;
}
async function takeChallenge(env, cid, kind) { // ใช้ได้ครั้งเดียว
  if (typeof cid !== 'string' || cid.length > 64) return null;
  const v = await env.KV.get('chal:' + cid, 'json');
  await env.KV.delete('chal:' + cid);
  return v && v.kind === kind ? v.challenge : null;
}

// ---------- data ----------
async function handleData(request, env) {
  const cur = (await env.KV.get('data', 'json')) || { rev: 0, data: null };
  if (request.method === 'GET') return reply(cur);
  if (request.method === 'PUT') {
    const text = await request.text();
    if (text.length > MAX_BYTES) return reply({ error: 'too large' }, 413);
    let body;
    try { body = JSON.parse(text); } catch { return reply({ error: 'bad json' }, 400); }
    if (!Number.isInteger(body.baseRev) || !body.data || !Array.isArray(body.data.projects)) return reply({ error: 'bad shape' }, 400);
    // ถ้าเครื่องอื่นเขียนไปก่อน ให้ปฏิเสธ ไม่เขียนทับเงียบ ๆ
    if (body.baseRev !== cur.rev) return reply({ error: 'conflict', rev: cur.rev }, 409);
    if (cur.data) await env.KV.put('prev', JSON.stringify(cur)); // เก็บเวอร์ชันก่อนหน้าไว้ 1 ชุด
    const next = { rev: cur.rev + 1, data: body.data };
    await env.KV.put('data', JSON.stringify(next));
    return reply({ rev: next.rev });
  }
  return reply({ error: 'method not allowed' }, 405);
}

// ---------- email + password ----------
const MIN_PASSWORD = 12;
const normEmail = (s) => String(s || '').trim().toLowerCase();

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  // 100000 คือเพดานของ Workers
  return toB64u(new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: fromB64u(salt), iterations: 100000 }, key, 256)));
}

async function endOtherSessions(request, env) {
  const t = cookieOf(request, COOKIE);
  const keep = t ? 'sess:' + (await sha256hex(t)) : '';
  const { keys } = await env.KV.list({ prefix: 'sess:' });
  await Promise.all(keys.filter((k) => k.name !== keep).map((k) => env.KV.delete(k.name)));
}

async function handlePassword(path, request, env) {
  const { email, password } = (await request.json().catch(() => null)) || {};
  const mail = normEmail(email);

  if (path === '/api/password/login') {
    // จำกัดจำนวนครั้งทั้งต่อ IP และรวมทุก IP กันเดารหัส
    for (const key of ['ip:' + (request.headers.get('cf-connecting-ip') || ''), 'all']) {
      if (!(await env.LOGIN_LIMIT.limit({ key })).success) return reply({ error: 'slow down' }, 429);
    }
    const rec = await env.KV.get('password', 'json');
    if (!rec || typeof password !== 'string' || password.length > 200) return reply({ error: 'denied' }, 401);
    const ok = await same(await hashPassword(password, rec.salt), rec.hash);
    if (!ok || mail !== rec.email) return reply({ error: 'denied' }, 401);
    return reply({ ok: true }, 200, { 'set-cookie': await startSession(env) });
  }

  // ตั้งหรือเปลี่ยนรหัสผ่าน: ต้องล็อกอินอยู่แล้วเท่านั้น
  if (path === '/api/password/set') {
    if (!(await hasSession(request, env))) return reply({ error: 'unauthorized' }, 401);
    if (!/^[^\s@]+@[^\s@]+$/.test(mail) || typeof password !== 'string' || password.length < MIN_PASSWORD || password.length > 200) return reply({ error: 'bad input' }, 400);
    const salt = randomToken(16);
    await env.KV.put('password', JSON.stringify({ email: mail, salt, hash: await hashPassword(password, salt) }));
    await endOtherSessions(request, env);
    return reply({ ok: true });
  }
  return reply({ error: 'not found' }, 404);
}

// ---------- passkeys ----------
async function handleAuth(path, request, env, url) {
  const rpID = url.hostname, origin = url.origin, rpName = 'สมุดรายได้เสริม';

  if (path === '/api/session') {
    return reply({
      ok: await hasSession(request, env), hasCreds: (await getCreds(env)).length > 0,
      hasPassword: !!(await env.KV.get('password')),
    });
  }
  if (path === '/api/logout' && request.method === 'POST') {
    const t = cookieOf(request, COOKIE);
    if (t) await env.KV.delete('sess:' + (await sha256hex(t)));
    return reply({ ok: true }, 200, { 'set-cookie': `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0` });
  }
  if (request.method !== 'POST') return reply({ error: 'method not allowed' }, 405);

  if (path.startsWith('/api/password/')) return handlePassword(path, request, env);

  // เข้าสู่ระบบด้วย Passkey
  if (path === '/api/auth/options') {
    const creds = await getCreds(env);
    if (!creds.length) return reply({ error: 'no passkey' }, 409);
    const options = await generateAuthenticationOptions({
      rpID, userVerification: 'required',
      allowCredentials: creds.map((c) => ({ id: c.id, transports: c.transports })),
    });
    return reply({ cid: await saveChallenge(env, options.challenge, 'auth'), options });
  }
  if (path === '/api/auth/verify') {
    const { cid, response } = await request.json().catch(() => ({}));
    const challenge = await takeChallenge(env, cid, 'auth');
    const creds = await getCreds(env);
    const cred = challenge && response && creds.find((c) => c.id === response.id);
    if (!cred) return reply({ error: 'denied' }, 401);
    try {
      const v = await verifyAuthenticationResponse({
        response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID,
        requireUserVerification: true,
        credential: { id: cred.id, publicKey: fromB64u(cred.publicKey), counter: cred.counter, transports: cred.transports },
      });
      if (!v.verified) return reply({ error: 'denied' }, 401);
      cred.counter = v.authenticationInfo.newCounter;
      await env.KV.put('creds', JSON.stringify(creds));
      return reply({ ok: true }, 200, { 'set-cookie': await startSession(env) });
    } catch { return reply({ error: 'denied' }, 401); }
  }

  // ลงทะเบียน passkey: ต้องมี session แล้ว หรือ (ยังไม่มี passkey เลย และรู้ SETUP_KEY)
  if (path === '/api/reg/options' || path === '/api/reg/verify') {
    const creds = await getCreds(env);
    const viaSession = await hasSession(request, env);
    const viaSetup = !creds.length && (await same(request.headers.get('x-setup-key') || '', env.SETUP_KEY));
    if (!viaSession && !viaSetup) return reply({ error: 'unauthorized' }, 401);

    if (path === '/api/reg/options') {
      const options = await generateRegistrationOptions({
        rpName, rpID, userName: 'owner', userDisplayName: 'เจ้าของสมุด',
        userID: enc.encode('owner'), attestationType: 'none',
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
        excludeCredentials: creds.map((c) => ({ id: c.id, transports: c.transports })),
      });
      return reply({ cid: await saveChallenge(env, options.challenge, 'reg'), options });
    }
    const { cid, response, name } = await request.json().catch(() => ({}));
    const challenge = await takeChallenge(env, cid, 'reg');
    if (!challenge || !response) return reply({ error: 'expired' }, 400);
    try {
      const v = await verifyRegistrationResponse({
        response, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
      });
      if (!v.verified) return reply({ error: 'denied' }, 401);
      const c = v.registrationInfo.credential;
      creds.push({
        id: c.id, publicKey: toB64u(c.publicKey), counter: c.counter, transports: c.transports,
        name: String(name || 'อุปกรณ์').slice(0, 40), created: new Date().toISOString().slice(0, 10),
      });
      await env.KV.put('creds', JSON.stringify(creds));
      return reply({ ok: true, count: creds.length }, 200, viaSetup ? { 'set-cookie': await startSession(env) } : {});
    } catch { return reply({ error: 'denied' }, 401); }
  }
  return reply({ error: 'not found' }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (!path.startsWith('/api/')) return env.ASSETS.fetch(request);

    // กัน CSRF: คำขอที่แก้ข้อมูลต้องมาจากหน้าเว็บของเราเอง
    if (request.method !== 'GET' && request.headers.get('origin') !== url.origin) return reply({ error: 'bad origin' }, 403);

    if (path === '/api/data') {
      if (!(await hasSession(request, env))) return reply({ error: 'unauthorized' }, 401);
      return handleData(request, env);
    }
    return handleAuth(path, request, env, url);
  },
};
