# Manga World

Vercel'da ishlaydi: `public/` — sayt, `api/index.js` — server qismi.

## Vercel'da bir martalik sozlash
1. Vercel → loyiha (wildbek) → **Storage** → **Blob** yarating (rasmlar uchun) va loyihaga ulang.
2. Xuddi shu joydan **Upstash Redis** (Marketplace) yarating va ulang (asarlar va foydalanuvchilar uchun).
3. **Settings → Environment Variables**: `ADMIN_PASSWORD` (o'z parolingiz) va `SESSION_SECRET` (uzun tasodifiy matn) qo'shing.
4. **Deployments** → oxirgisi → **Redeploy**.

Parollar bazada hash ko'rinishida saqlanadi. Admin paroli faqat Vercel'da turadi.
