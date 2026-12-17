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
  redis = {
    get: async k => { const v = await c.get(k); return v === null ? null : JSON.parse(v); },
    set: async (k, v, o) => o && o.nx ? c.set(k, JSON.stringify(v), 'NX') : c.set(k, JSON.stringify(v))
  };
}
const SECRET = process.env.SESSION_SECRET || process.env.ADMIN_PASSWORD || '';
const b64 = s => Buffer.from(s).toString('base64url');
const sign = s => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
const same = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const hash = (p, salt) => crypto.scryptSync(p, salt, 32).toString('hex');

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
const load = async () => (await redis.get('manga')) || [];

const app = express();
app.use(express.json({ limit: '100kb' }));
const wrap = f => (q, s) => f(q, s).catch(e => { console.error(e); s.status(500).json({ error: 'Server xatosi' }); });

const login = (res, name) => res.json({ token: makeToken(name), name });
app.post('/api/register', wrap(async (q, s) => {
  const name = clip(q.body.name, 20), p = String(q.body.password || '');
  if (name.length < 3 || p.length < 6) return s.status(400).json({ error: "Nom 3-20 belgi, parol kamida 6 belgi bo'lsin" });
  const salt = crypto.randomBytes(16).toString('hex');
  const ok = await redis.set('user:' + name.toLowerCase(), { name, salt, hash: hash(p, salt) }, { nx: true });
  if (!ok) return s.status(400).json({ error: 'Bu nom band' });
  login(s, name);
}));
app.post('/api/login', wrap(async (q, s) => {
  const u = await redis.get('user:' + clip(q.body.name, 20).toLowerCase());
  if (!u || !same(hash(String(q.body.password || ''), u.salt), u.hash)) return s.status(401).json({ error: "Nom yoki parol noto'g'ri" });
  login(s, u.name);
}));
app.get('/api/me', (q, s) => s.json({ name: who(q) }));
app.post('/api/admin', (q, s) => isAdmin(q) ? s.json({ ok: true }) : s.status(401).json({ error: "Parol noto'g'ri" }));
app.get('/api/manga', wrap(async (q, s) => s.json(await load())));

// Rasm yuklash: brauzer rasmni siqib yuboradi (JPEG, ~1 MB), Vercel limiti 4.5 MB
app.post('/api/upload', express.raw({ type: 'image/jpeg', limit: '4mb' }), wrap(async (q, s) => {
  if (!isAdmin(q) && !who(q)) return s.status(401).json({ error: 'Avval tizimga kiring' });
  const b = q.body;
  if (!Buffer.isBuffer(b) || b.length < 100 || b[0] !== 0xFF || b[1] !== 0xD8) return s.status(400).json({ error: 'Faqat rasm (JPEG)' });
  const r = await put('img/' + Date.now() + '.jpg', b, { access: 'public', contentType: 'image/jpeg', addRandomSuffix: true });
  s.json({ url: r.url });
}));

app.post('/api/manga', wrap(async (q, s) => {
  const title = clip(q.body.title, 100); if (!title) return s.status(400).json({ error: 'Nomi kerak' });
  const lib = isAdmin(q) && q.body.kind === 'lib', u = lib ? null : who(q);
  if (!lib && !u) return s.status(401).json({ error: 'Avval tizimga kiring' });
  const cv = q.body.cover;
  if (cv && !okUrl(cv)) return s.status(400).json({ error: 'Muqova noto\'g\'ri' });
  const m = { id: Date.now(), title, genre: clip(q.body.genre, 30) || 'Boshqa', desc: clip(q.body.desc, 2000), cover: cv || '/cover.svg', chapters: [] };
  if (u) m.u = u;
  const db = await load(); db.push(m); await redis.set('manga', db); s.json(m);
}));

app.post('/api/manga/:id/chapters', wrap(async (q, s) => {
  const db = await load(), m = db.find(x => x.id == q.params.id);
  if (!m) return s.status(404).json({ error: 'Topilmadi' });
  const u = who(q);
  if (!isAdmin(q) && !(u && m.u === u)) return s.status(403).json({ error: "Ruxsat yo'q" });
  const pages = Array.isArray(q.body.pages) ? q.body.pages : [];
  if (!pages.length || pages.length > 300 || !pages.every(okUrl)) return s.status(400).json({ error: 'Rasm kerak' });
  const n = m.chapters.length ? m.chapters[m.chapters.length - 1].id + 1 : 1;
  m.chapters.push({ id: n, title: clip(q.body.title, 100) || n + '-bob', pages });
  await redis.set('manga', db); s.json(m);
}));

module.exports = app;
