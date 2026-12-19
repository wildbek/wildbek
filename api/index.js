const express = require('express'), crypto = require('crypto');
const { put } = require('@vercel/blob');

// Ikkala turdagi Redis ham ishlaydi: Upstash (REST) yoki oddiy REDIS_URL
const restUrl = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
let redis;
if (restUrl) {
  const { Redis } = require('@upstash/redis');
  redis = new Redis({ url: restUrl, token: process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN });
} else {
  const IORedis = require('ioredis');
  const c = new IORedis(process.env.REDIS_URL, { maxRetriesPerRequest: 2 });
  const parse = v => (v === null || v === undefined ? null : JSON.parse(v));
  redis = {
    get: async k => parse(await c.get(k)),
    set: async (k, v, o = {}) => { const a = [k, JSON.stringify(v)]; if (o.ex) a.push('EX', o.ex); if (o.nx) a.push('NX'); return c.set(...a); },
    incr: k => c.incr(k),
    expire: (k, sec) => c.expire(k, sec),
    sadd: (k, m) => c.sadd(k, m),
    smembers: k => c.smembers(k),
    srem: (k, m) => c.srem(k, m),
    scard: k => c.scard(k),
    del: k => c.del(k),
    mget: async keys => (await c.mget(...keys)).map(parse)
  };
}

const SECRET = process.env.SESSION_SECRET || process.env.ADMIN_PASSWORD || '';
const b64 = s => Buffer.from(s).toString('base64url');
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const same = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && crypto.timingSafeEqual(a, b); };
// Asinxron scrypt: server boshqa so'rovlarni to'xtatmaydi (natija eski scryptSync bilan bir xil)
const hash = (p, salt) => new Promise((res, rej) => crypto.scrypt(p, salt, 32, (e, k) => e ? rej(e) : res(k.toString('hex'))));
const DUMMY_SALT = '00'.repeat(16);

// Sessiya tokeni: nom.muddat.imzo (server xotirasiga bog'liq emas)
const makeToken = name => { const p = b64(name) + '.' + (Date.now() + 30 * 864e5); return p + '.' + sign(p); };
function who(r) {
  const t = String(r.get('x-token') || '').split('.');
  if (t.length !== 3 || !SECRET || !same(t[2], sign(t[0] + '.' + t[1])) || Date.now() > +t[1]) return null;
  return Buffer.from(t[0], 'base64url').toString();
}
const isAdmin = r => !!process.env.ADMIN_PASSWORD && same(r.get('x-admin') || '', encodeURIComponent(process.env.ADMIN_PASSWORD));

const okUrl = u => { try { const x = new URL(u); return x.protocol === 'https:' && x.hostname.endsWith('.public.blob.vercel-storage.com'); } catch (e) { return false; } };
const clip = (v, n) => String(v || '').trim().slice(0, n);

// ---------- Foydalanuvchi nomi qoidalari ----------
const RESERVED = new Set(['admin', 'administrator', 'moderator', 'mod', 'support', 'root', 'system', 'mangaworld', 'manga', 'owner', 'staff', 'api', 'null', 'undefined']);
const cleanName = v => String(v || '').normalize('NFKC').trim();
const nameKey = n => n.toLowerCase(); // "Ali" va "ali" bir xil nom hisoblanadi
function checkName(n) {
  if (!/^[\p{L}\p{N}_.-]{3,20}$/u.test(n)) return 'Nom 3-20 belgi: harf, raqam, _ . - ruxsat etiladi';
  if (/\p{Script=Latin}/u.test(n) && /\p{Script=Cyrillic}/u.test(n)) return 'Nomda lotin va kirill harflarini aralashtirmang';
  if (RESERVED.has(nameKey(n))) return 'Bu nom band';
  return null;
}

// ---------- So'rovlar sonini cheklash (rate limit) ----------
const clientIp = q => String(q.get('x-real-ip') || String(q.get('x-forwarded-for') || '').split(',')[0] || (q.socket && q.socket.remoteAddress) || 'ip').trim();
async function hit(key, windowSec) {
  const n = await redis.incr(key);
  if (n === 1) await redis.expire(key, windowSec);
  return n;
}
const TOO_MANY = "Juda ko'p urinish. Birozdan so'ng qayta urinib ko'ring";
// by — kim bo'yicha sanash (standart: IP); adminFree — admin cheklanmasin
const limit = (name, max, windowSec, by, adminFree) => async (q, s, next) => {
  try {
    if (adminFree && isAdmin(q)) return next();
    const n = await hit('rl:' + name + ':' + (by ? by(q) : clientIp(q)), windowSec);
    if (n > max) { s.set('Retry-After', String(windowSec)); return s.status(429).json({ error: TOO_MANY }); }
  } catch (e) { console.error('limit', e); }
  next();
};
const byUser = q => who(q) || clientIp(q);

// ---------- Asarlar: har biri alohida kalitda (manga:ID), ro'yxat manga:ids da ----------
let migrated = false;
async function ensureMigrated() {
  if (migrated) return;
  if (!(await redis.get('manga:migrated'))) {
    // Eski tuzilma: bitta 'manga' kaliti ostida butun ro'yxat. Nusxa saqlanadi, o'chirilmaydi.
    const old = await redis.get('manga');
    if (Array.isArray(old) && old.length) {
      for (const m of old) { await redis.set('manga:' + m.id, m); await redis.sadd('manga:ids', String(m.id)); }
      await redis.set('manga:legacy-backup', old);
    }
    await redis.set('manga:migrated', 1);
  }
  migrated = true;
}
const validId = v => /^\d{1,16}$/.test(String(v));
async function loadAll() {
  await ensureMigrated();
  const ids = ((await redis.smembers('manga:ids')) || []).map(String).filter(validId);
  if (!ids.length) return [];
  const items = (await redis.mget(...ids.map(i => 'manga:' + i))) || [];
  return items.filter(Boolean).sort((a, b) => a.id - b.id);
}

// ---------- Tasdiq tizimi ----------
// Foydalanuvchi asari/bobi st:'pending' bilan saqlanadi va admin tasdiqlaguncha boshqalarga ko'rinmaydi.
// st yo'q bo'lsa (eski yoki admin qo'shgan) — tasdiqlangan hisoblanadi.
const chOk = c => c.st !== 'pending';
function view(m, u, admin) {
  if (admin) return m;                                   // admin hammasini ko'radi
  const mine = !!u && m.u === u;
  if (m.st === 'pending' && !mine) return null;          // tasdiqlanmagan asar — faqat egasiga
  return mine ? m : Object.assign({}, m, { chapters: m.chapters.filter(chOk) });
}

const app = express();
app.use(express.json({ limit: '100kb' }));
const wrap = f => (q, s) => f(q, s).catch(e => { console.error(e); s.status(500).json({ error: 'Server xatosi' }); });

// Noto'g'ri admin parolini tez-tez sinab ko'rishni to'sadi (barcha yo'llarda)
app.use(async (q, s, next) => {
  try {
    if (q.get('x-admin')) {
      const key = 'rl:adminfail:' + clientIp(q);
      if ((Number(await redis.get(key)) || 0) >= 10) { s.set('Retry-After', '600'); return s.status(429).json({ error: TOO_MANY }); }
      if (!isAdmin(q)) await hit(key, 600);
    }
  } catch (e) { console.error('adminfail', e); }
  next();
});

// ---------- Hisob: ro'yxatdan o'tish, kirish, parolni tiklash ----------
const login = (res, u) => res.json({ token: makeToken(u.name), name: u.name, full: u.full || '' });
const normEmail = v => String(v || '').trim().toLowerCase();
const normPhone = v => { let d = String(v || '').replace(/\D/g, ''); if (d.length === 9) d = '998' + d; return /^998\d{9}$/.test(d) ? '+' + d : ''; };
const okEmail = e => e.length <= 100 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
const maskEmail = e => e.replace(/^(.).*(@.*)$/, '$1***$2');
const newCode = () => String(crypto.randomInt(100000, 1000000));
const codeHash = (scope, code) => sign('code:' + scope + ':' + code);
const fail = (s, msg, st) => s.status(st || 400).json({ error: msg });

// Xat yuborish: RESEND_API_KEY (Resend) yoki SMTP_* (masalan Gmail) sozlangan bo'lsa ishlaydi
const mailOn = () => !!(process.env.RESEND_API_KEY || process.env.SMTP_HOST);
const mailFrom = () => process.env.MAIL_FROM || (process.env.SMTP_USER ? 'Manga World <' + process.env.SMTP_USER + '>' : 'Manga World <onboarding@resend.dev>');
async function sendMail(to, subject, text) {
  if (process.env.RESEND_API_KEY) {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: mailFrom(), to: [to], subject, text })
    });
    if (!r.ok) throw new Error('Resend ' + r.status + ' ' + await r.text());
  } else {
    const port = +process.env.SMTP_PORT || 465;
    const t = require('nodemailer').createTransport({ host: process.env.SMTP_HOST, port, secure: port === 465, auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
    await t.sendMail({ from: mailFrom(), to, subject, text });
  }
}

// Nom, email va telefon — hammasi noyob. Biri band bo'lsa hech narsa saqlanmaydi.
async function createUser(rec) {
  const k = nameKey(rec.name);
  if (!(await redis.set('user:' + k, rec, { nx: true }))) return 'Bu nom band';
  if (!(await redis.set('email:' + rec.email, k, { nx: true }))) { await redis.del('user:' + k); return "Bu email allaqachon ro'yxatdan o'tgan"; }
  if (!(await redis.set('phone:' + rec.phone, k, { nx: true }))) { await redis.del('user:' + k); await redis.del('email:' + rec.email); return "Bu telefon raqam allaqachon ro'yxatdan o'tgan"; }
  return null;
}

// Yozayotganda "bu nom band" deb ko'rsatish uchun
app.get('/api/check-login', limit('chk', 60, 600), wrap(async (q, s) => {
  const n = cleanName(q.query.login), bad = checkName(n);
  if (bad) return s.json({ free: false, error: bad });
  s.json((await redis.get('user:' + nameKey(n))) ? { free: false, error: 'Bu nom band' } : { free: true });
}));

// 1-qadam: ma'lumotlarni tekshirish. Pochta sozlangan bo'lsa emailga kod yuboriladi.
app.post('/api/register', limit('reg', 30, 3600), wrap(async (q, s) => {
  const b = q.body, full = cleanName(clip(b.full, 40)), name = cleanName(b.login), email = normEmail(b.email), phone = normPhone(b.phone), p = String(b.password || '');
  if (full.length < 2) return fail(s, 'Ismingizni kiriting');
  const bad = checkName(name); if (bad) return fail(s, bad);
  if (!okEmail(email)) return fail(s, "Email noto'g'ri");
  if (!phone) return fail(s, "Telefon raqam noto'g'ri (masalan +998901234567)");
  if (p.length < 6 || p.length > 100) return fail(s, "Parol 6-100 belgi bo'lsin");
  const key = nameKey(name);
  if (await redis.get('user:' + key)) return fail(s, 'Bu nom band');
  if (await redis.get('email:' + email)) return fail(s, "Bu email allaqachon ro'yxatdan o'tgan");
  if (await redis.get('phone:' + phone)) return fail(s, "Bu telefon raqam allaqachon ro'yxatdan o'tgan");
  const salt = crypto.randomBytes(16).toString('hex');
  const rec = { name, full, email, phone, salt, hash: await hash(p, salt), at: Date.now() };
  if (!mailOn()) { // pochta sozlanmagan: kodsiz, darhol ochiladi (parolni tiklab bo'lmaydi)
    const e = await createUser(rec); if (e) return fail(s, e);
    return login(s, rec);
  }
  const held = await redis.get('pend:' + key); // tasdiq kutayotgan nom boshqa emailga band
  if (held && held.rec.email !== email) return fail(s, 'Bu nom band');
  // Xat yuborish qattiq cheklanadi: spam va birovning emailiga ko'p xat yuborishning oldini oladi
  if (await hit('rl:mailip:' + clientIp(q), 3600) > 8 || await hit('rl:mailto:' + email, 3600) > 3) return s.status(429).json({ error: TOO_MANY });
  const code = newCode();
  await redis.set('pend:' + key, { rec: Object.assign(rec, { ev: 1 }), code: codeHash('pend:' + key, code), tries: 0 }, { ex: 900 });
  try {
    await sendMail(email, 'Manga World: tasdiqlash kodi', 'Tasdiqlash kodingiz: ' + code + "\n\nKod 15 daqiqa amal qiladi. Agar bu siz bo'lmasangiz, xatni e'tiborsiz qoldiring.");
  } catch (e) { console.error('mail', e); await redis.del('pend:' + key); return fail(s, "Xat yuborib bo'lmadi. Keyinroq urinib ko'ring", 502); }
  s.json({ verify: true, email: maskEmail(email) });
}));

// 2-qadam: emailga kelgan kodni kiritish — hisob shu yerda yaratiladi
app.post('/api/register/verify', limit('regv', 20, 600), wrap(async (q, s) => {
  const key = nameKey(cleanName(q.body.login)), pend = await redis.get('pend:' + key);
  if (!pend) return fail(s, "Kod muddati tugagan. Qaytadan ro'yxatdan o'ting");
  if (pend.tries >= 5) { await redis.del('pend:' + key); return fail(s, "Juda ko'p xato urinish. Qaytadan ro'yxatdan o'ting"); }
  if (!same(codeHash('pend:' + key, String(q.body.code || '').trim()), pend.code)) {
    pend.tries++; await redis.set('pend:' + key, pend, { ex: 900 });
    return fail(s, "Kod noto'g'ri");
  }
  const e = await createUser(pend.rec); if (e) return fail(s, e);
  await redis.del('pend:' + key);
  login(s, pend.rec);
}));

// Kirish: faqat foydalanuvchi nomi va parol
app.post('/api/login', limit('login', 30, 600), wrap(async (q, s) => {
  const key = nameKey(cleanName(q.body.login || q.body.name));
  // Bitta akkauntni turli IP'lardan terib ko'rishga qarshi
  if (await hit('rl:loginname:' + key, 900) > 20) return s.status(429).json({ error: TOO_MANY });
  const u = await redis.get('user:' + key);
  const h = await hash(String(q.body.password || '').slice(0, 100), u ? u.salt : DUMMY_SALT);
  if (!u || !same(h, u.hash)) return s.status(401).json({ error: "Nom yoki parol noto'g'ri" });
  await touch(key);
  login(s, u);
}));

// Parolni tiklash: nom yoki email kiritiladi, emailga 6 xonali kod yuboriladi
const idKey = async id => { id = String(id || '').trim(); return id.includes('@') ? await redis.get('email:' + normEmail(id)) : nameKey(cleanName(id)); };
app.post('/api/forgot', limit('forgot', 10, 3600), wrap(async (q, s) => {
  if (!mailOn()) return fail(s, 'Parolni tiklash hozircha mavjud emas', 503);
  const key = await idKey(q.body.id || q.body.email || q.body.login);
  const u = key && await redis.get('user:' + key);
  // Hisob bor-yo'qligi javobdan bilinmasligi uchun javob doim bir xil
  if (u && u.email && await hit('rl:forgotacct:' + key, 3600) <= 3) {
    const code = newCode();
    await redis.set('reset:' + key, { code: codeHash('reset:' + key, code), tries: 0 }, { ex: 900 });
    try { await sendMail(u.email, 'Manga World: parolni tiklash', 'Parolni tiklash kodi: ' + code + "\n\nKod 15 daqiqa amal qiladi. Agar siz so'ramagan bo'lsangiz, xatni e'tiborsiz qoldiring."); }
    catch (e) { console.error('mail', e); }
  }
  s.json({ ok: true, message: "Agar bunday hisob mavjud bo'lsa, emailga tiklash kodi yuborildi" });
}));

app.post('/api/reset', limit('reset', 10, 600), wrap(async (q, s) => {
  const pw = String(q.body.password || ''), BAD = "Kod noto'g'ri yoki muddati tugagan";
  if (pw.length < 6 || pw.length > 100) return fail(s, "Parol 6-100 belgi bo'lsin");
  const key = await idKey(q.body.id || q.body.email || q.body.login), r = key && await redis.get('reset:' + key);
  if (!r) return fail(s, BAD);
  if (r.tries >= 5) { await redis.del('reset:' + key); return fail(s, BAD); }
  if (!same(codeHash('reset:' + key, String(q.body.code || '').trim()), r.code)) {
    r.tries++; await redis.set('reset:' + key, r, { ex: 900 });
    return fail(s, BAD);
  }
  const u = await redis.get('user:' + key); if (!u) return fail(s, BAD);
  u.salt = crypto.randomBytes(16).toString('hex'); u.hash = await hash(pw, u.salt);
  await redis.set('user:' + key, u); await redis.del('reset:' + key);
  login(s, u);
}));

// ---------- Shaxsiy profil ----------
const need = (q, s) => { const n = who(q); if (!n) { s.status(401).json({ error: 'Avval tizimga kiring' }); return null; } return { name: n, key: nameKey(n) }; };
const dayStr = (off = 0) => new Date(Date.now() + 5 * 36e5 - off * 864e5).toISOString().slice(0, 10); // O'zbekiston vaqti (UTC+5)
const brief = m => ({ id: m.id, title: m.title, cover: m.cover, total: m.chapters.length });
// Seriya: ketma-ket necha kun sayt ishlatilgan
async function touch(key) {
  const t = dayStr(), st = (await redis.get('streak:' + key)) || { n: 0, last: '' };
  if (st.last === t) return st;
  st.n = st.last === dayStr(1) ? st.n + 1 : 1; st.last = t;
  await redis.set('streak:' + key, st);
  return st;
}
// Ko'rinadigan asar (tasdiqlanmagan boshqalarniki yo'q)
async function visibleManga(id, name) {
  if (!validId(id)) return null;
  await ensureMigrated();
  const m = await redis.get('manga:' + id);
  return m ? view(m, name, false) : null;
}

app.get('/api/profile', limit('prof', 120, 600, byUser), wrap(async (q, s) => {
  const me = need(q, s); if (!me) return;
  s.set('Cache-Control', 'no-store');
  const u = await redis.get('user:' + me.key);
  if (!u) return s.status(401).json({ error: 'Avval tizimga kiring' });
  const streak = await touch(me.key);
  const all = await loadAll(), byId = new Map(all.map(m => [String(m.id), view(m, me.name, false)]));
  const hist = (await redis.get('hist:' + me.key)) || {}, lib = (await redis.get('lib:' + me.key)) || {};
  const list = l => (lib[l] || []).map(id => byId.get(String(id))).filter(Boolean).map(brief);
  const cont = Object.entries(hist).sort((a, b) => b[1].t - a[1].t).map(([id, h]) => {
    const m = byId.get(String(id)); if (!m) return null;
    return Object.assign(brief(m), { chapter: h.c, index: m.chapters.findIndex(c => c.id === h.c) + 1, t: h.t });
  }).filter(Boolean).slice(0, 12);
  const n = q.query.range === 'month' ? 30 : 7, days = [];
  for (let i = n - 1; i >= 0; i--) days.push(dayStr(i));
  const counts = (await redis.mget(...days.map(d => 'd:' + me.key + ':' + d))).map(v => Number(v) || 0);
  const works = all.filter(m => m.u === me.name).map(m => ({ id: m.id, title: m.title, cover: m.cover, st: m.st || 'ok', chapters: m.chapters.length, pending: m.chapters.filter(c => c.st === 'pending').length }));
  s.json({
    name: u.name, full: u.full || '', email: u.email || '', phone: u.phone || '', avatar: u.av || '', banner: u.bn || '', joined: u.at || null,
    stats: { chapters: await redis.scard('read:' + me.key), streak: streak.n, works: works.length },
    continue: cont, library: { reading: list('reading'), saved: list('saved') },
    chart: { days, counts }, works
  });
}));

// Bob ochilganda sayt shu so'rovni yuboradi: davom ettirish, o'qilgan boblar soni, statistika
app.post('/api/progress', limit('prog', 120, 600, byUser), wrap(async (q, s) => {
  const me = need(q, s); if (!me) return;
  const id = String(q.body.manga), cid = Number(q.body.chapter);
  const m = Number.isInteger(cid) && await visibleManga(id, me.name);
  if (!m || !m.chapters.some(c => c.id === cid)) return fail(s, 'Topilmadi', 404);
  const hist = (await redis.get('hist:' + me.key)) || {};
  hist[id] = { c: cid, t: Date.now() };
  await redis.set('hist:' + me.key, Object.fromEntries(Object.entries(hist).sort((a, b) => b[1].t - a[1].t).slice(0, 100)));
  const lib = (await redis.get('lib:' + me.key)) || {};
  lib.reading = [id].concat((lib.reading || []).map(String).filter(x => x !== id)).slice(0, 200);
  await redis.set('lib:' + me.key, lib);
  const isNew = await redis.sadd('read:' + me.key, id + ':' + cid); // 1 — bu bob birinchi marta o'qildi
  if (isNew) { const k = 'd:' + me.key + ':' + dayStr(); if (await redis.incr(k) === 1) await redis.expire(k, 40 * 86400); }
  await touch(me.key);
  s.json({ ok: true, new: !!isNew });
}));

// Kutubxona: list = 'reading' (o'qiyotganlar) yoki 'saved' (saqlanganlar); on=false — olib tashlash
app.post('/api/library', limit('lib', 120, 600, byUser), wrap(async (q, s) => {
  const me = need(q, s); if (!me) return;
  const id = String(q.body.manga), l = q.body.list, on = q.body.on !== false;
  if (!['reading', 'saved'].includes(l)) return fail(s, "Noto'g'ri so'rov");
  if (!(await visibleManga(id, me.name))) return fail(s, 'Topilmadi', 404);
  const lib = (await redis.get('lib:' + me.key)) || {}, cur = (lib[l] || []).map(String).filter(x => x !== id);
  lib[l] = on ? [id].concat(cur).slice(0, 200) : cur;
  await redis.set('lib:' + me.key, lib);
  s.json({ ok: true, list: l, on });
}));

// Shaxsiy ma'lumotlar: ism, avatar, orqa fon (rasmlar /api/upload orqali yuklangan manzil bo'lishi kerak)
app.post('/api/profile/update', limit('pupd', 20, 3600, byUser), wrap(async (q, s) => {
  const me = need(q, s); if (!me) return;
  const u = await redis.get('user:' + me.key); if (!u) return s.status(401).json({ error: 'Avval tizimga kiring' });
  const b = q.body;
  if ('full' in b) { const f = cleanName(clip(b.full, 40)); if (f.length < 2) return fail(s, 'Ism kamida 2 belgi'); u.full = f; }
  for (const [f, k] of [['avatar', 'av'], ['banner', 'bn']]) if (f in b) { if (b[f] && !okUrl(b[f])) return fail(s, "Rasm manzili noto'g'ri"); u[k] = b[f] || ''; }
  await redis.set('user:' + me.key, u);
  s.json({ ok: true, full: u.full || '', avatar: u.av || '', banner: u.bn || '' });
}));

app.post('/api/password', limit('pw', 10, 3600, byUser), wrap(async (q, s) => {
  const me = need(q, s); if (!me) return;
  const u = await redis.get('user:' + me.key); if (!u) return s.status(401).json({ error: 'Avval tizimga kiring' });
  const pw = String(q.body.password || '');
  if (pw.length < 6 || pw.length > 100) return fail(s, "Parol 6-100 belgi bo'lsin");
  if (!same(await hash(String(q.body.old || '').slice(0, 100), u.salt), u.hash)) return fail(s, "Eski parol noto'g'ri", 401);
  u.salt = crypto.randomBytes(16).toString('hex'); u.hash = await hash(pw, u.salt);
  await redis.set('user:' + me.key, u);
  s.json({ ok: true });
}));

app.get('/api/me', (q, s) => s.json({ name: who(q) }));
app.post('/api/admin', (q, s) => isAdmin(q) ? s.json({ ok: true }) : s.status(401).json({ error: "Parol noto'g'ri" }));
app.get('/api/manga', wrap(async (q, s) => {
  const u = who(q), admin = isAdmin(q);
  s.set('Cache-Control', 'no-store'); // javob foydalanuvchiga qarab farq qiladi
  s.json((await loadAll()).map(m => view(m, u, admin)).filter(Boolean));
}));

// Rasm yuklash: brauzer rasmni siqib yuboradi (JPEG, ~1 MB), Vercel limiti 4.5 MB
app.post('/api/upload', limit('up', 300, 3600, byUser, true), express.raw({ type: 'image/jpeg', limit: '4mb' }), wrap(async (q, s) => {
  if (!isAdmin(q) && !who(q)) return s.status(401).json({ error: 'Avval tizimga kiring' });
  const b = q.body;
  if (!Buffer.isBuffer(b) || b.length < 100 || b[0] !== 0xFF || b[1] !== 0xD8) return s.status(400).json({ error: 'Faqat rasm (JPEG)' });
  const r = await put('img/' + Date.now() + '.jpg', b, { access: 'public', contentType: 'image/jpeg', addRandomSuffix: true });
  s.json({ url: r.url });
}));

app.post('/api/manga', limit('mk', 20, 3600, byUser, true), wrap(async (q, s) => {
  const title = clip(q.body.title, 100); if (!title) return s.status(400).json({ error: 'Nomi kerak' });
  const lib = isAdmin(q) && q.body.kind === 'lib', u = lib ? null : who(q);
  if (!lib && !u) return s.status(401).json({ error: 'Avval tizimga kiring' });
  const cv = q.body.cover;
  if (cv && !okUrl(cv)) return s.status(400).json({ error: 'Muqova noto\'g\'ri' });
  await ensureMigrated();
  if (u && (await loadAll()).filter(x => x.u === u && x.st === 'pending').length >= 5)
    return s.status(400).json({ error: "Sizda tasdiq kutayotgan asarlar ko'p. Avval ular tasdiqlansin" });
  const m = { id: Date.now(), title, genre: clip(q.body.genre, 30) || 'Boshqa', desc: clip(q.body.desc, 2000), cover: cv || '/cover.svg', chapters: [], st: u ? 'pending' : 'ok' };
  if (u) m.u = u;
  // Yangi kalit: boshqa so'rov bilan to'qnashmaslik uchun nx
  for (let i = 0; i < 5; i++, m.id++) { if (await redis.set('manga:' + m.id, m, { nx: true })) break; }
  await redis.sadd('manga:ids', String(m.id));
  s.json(m);
}));

app.post('/api/manga/:id/chapters', limit('ch', 60, 3600, byUser, true), wrap(async (q, s) => {
  if (!validId(q.params.id)) return s.status(404).json({ error: 'Topilmadi' });
  await ensureMigrated();
  const key = 'manga:' + q.params.id, m = await redis.get(key);
  if (!m) return s.status(404).json({ error: 'Topilmadi' });
  const u = who(q);
  if (!isAdmin(q) && !(u && m.u === u)) return s.status(403).json({ error: "Ruxsat yo'q" });
  const pages = Array.isArray(q.body.pages) ? q.body.pages : [];
  if (!pages.length || pages.length > 300 || !pages.every(okUrl)) return s.status(400).json({ error: 'Rasm kerak' });
  const admin = isAdmin(q);
  if (!admin && m.chapters.filter(c => c.st === 'pending').length >= 20) return s.status(400).json({ error: "Tasdiq kutayotgan boblar ko'p" });
  const n = m.chapters.length ? m.chapters[m.chapters.length - 1].id + 1 : 1;
  const ch = { id: n, title: clip(q.body.title, 100) || n + '-bob', pages };
  if (!admin) ch.st = 'pending';
  m.chapters.push(ch);
  await redis.set(key, m); s.json(m);
}));

// Admin tasdig'i: asarni va uning hozirgi barcha boblarini tasdiqlaydi
app.post('/api/manga/:id/approve', wrap(async (q, s) => {
  if (!isAdmin(q)) return s.status(403).json({ error: "Ruxsat yo'q" });
  if (!validId(q.params.id)) return s.status(404).json({ error: 'Topilmadi' });
  const key = 'manga:' + q.params.id, m = await redis.get(key);
  if (!m) return s.status(404).json({ error: 'Topilmadi' });
  m.st = 'ok'; m.chapters.forEach(c => { delete c.st; });
  await redis.set(key, m); s.json(m);
}));

// Rad etish / o'chirish: admin yoki asar egasi
app.delete('/api/manga/:id', limit('del', 30, 3600, byUser, true), wrap(async (q, s) => {
  if (!validId(q.params.id)) return s.status(404).json({ error: 'Topilmadi' });
  const key = 'manga:' + q.params.id, m = await redis.get(key), u = who(q);
  if (!m) return s.status(404).json({ error: 'Topilmadi' });
  if (!isAdmin(q) && !(u && m.u === u)) return s.status(403).json({ error: "Ruxsat yo'q" });
  await redis.del(key); await redis.srem('manga:ids', String(q.params.id));
  s.json({ ok: true });
}));

app.delete('/api/manga/:id/chapters/:cid', limit('del', 30, 3600, byUser, true), wrap(async (q, s) => {
  if (!validId(q.params.id)) return s.status(404).json({ error: 'Topilmadi' });
  const key = 'manga:' + q.params.id, m = await redis.get(key), u = who(q);
  if (!m) return s.status(404).json({ error: 'Topilmadi' });
  if (!isAdmin(q) && !(u && m.u === u)) return s.status(403).json({ error: "Ruxsat yo'q" });
  m.chapters = m.chapters.filter(c => String(c.id) !== String(q.params.cid));
  await redis.set(key, m); s.json(m);
}));

// Noto'g'ri JSON, juda katta so'rov va boshqa xatolar uchun
app.use((e, q, s, n) => {
  console.error(e);
  s.status(e.status || 500).json({ error: e.status === 413 ? "Hajm juda katta" : e.status === 400 ? "Noto'g'ri so'rov" : 'Server xatosi' });
});

module.exports = app;
