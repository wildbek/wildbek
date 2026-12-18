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
    set: async (k, v, o) => o && o.nx ? c.set(k, JSON.stringify(v), 'NX') : c.set(k, JSON.stringify(v)),
    incr: k => c.incr(k),
    expire: (k, sec) => c.expire(k, sec),
    sadd: (k, m) => c.sadd(k, m),
    smembers: k => c.smembers(k),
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

const login = (res, name) => res.json({ token: makeToken(name), name });

app.post('/api/register', limit('reg', 5, 3600), wrap(async (q, s) => {
  const name = cleanName(q.body.name), p = String(q.body.password || '');
  const bad = checkName(name);
  if (bad) return s.status(400).json({ error: bad });
  if (p.length < 6 || p.length > 100) return s.status(400).json({ error: "Parol 6-100 belgi bo'lsin" });
  const salt = crypto.randomBytes(16).toString('hex');
  // nx: bir xil nom ikkinchi marta olinishi mumkin emas (bir vaqtda urinishda ham)
  const ok = await redis.set('user:' + nameKey(name), { name, salt, hash: await hash(p, salt) }, { nx: true });
  if (!ok) return s.status(400).json({ error: 'Bu nom band' });
  login(s, name);
}));

app.post('/api/login', limit('login', 10, 600), wrap(async (q, s) => {
  const key = nameKey(cleanName(q.body.name));
  // Bitta akkauntni turli IP'lardan terib ko'rishga qarshi
  if (await hit('rl:loginname:' + key, 900) > 20) return s.status(429).json({ error: TOO_MANY });
  const u = await redis.get('user:' + key);
  const h = await hash(String(q.body.password || '').slice(0, 100), u ? u.salt : DUMMY_SALT);
  if (!u || !same(h, u.hash)) return s.status(401).json({ error: "Nom yoki parol noto'g'ri" });
  login(s, u.name);
}));

app.get('/api/me', (q, s) => s.json({ name: who(q) }));
app.post('/api/admin', (q, s) => isAdmin(q) ? s.json({ ok: true }) : s.status(401).json({ error: "Parol noto'g'ri" }));
app.get('/api/manga', wrap(async (q, s) => s.json(await loadAll())));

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
  const m = { id: Date.now(), title, genre: clip(q.body.genre, 30) || 'Boshqa', desc: clip(q.body.desc, 2000), cover: cv || '/cover.svg', chapters: [] };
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
  const n = m.chapters.length ? m.chapters[m.chapters.length - 1].id + 1 : 1;
  m.chapters.push({ id: n, title: clip(q.body.title, 100) || n + '-bob', pages });
  await redis.set(key, m); s.json(m);
}));

// Noto'g'ri JSON, juda katta so'rov va boshqa xatolar uchun
app.use((e, q, s, n) => {
  console.error(e);
  s.status(e.status || 500).json({ error: e.status === 413 ? "Hajm juda katta" : e.status === 400 ? "Noto'g'ri so'rov" : 'Server xatosi' });
});

module.exports = app;
