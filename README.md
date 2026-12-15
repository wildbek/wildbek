# Manga World

## Kompyuterda ishga tushirish (Windows)
1. https://nodejs.org dan Node.js (LTS) o'rnating.
2. Zipni oching, papka manzil qatoriga `cmd` yozib Enter bosing.
3. Buyruqlar (parolni o'zingiznikiga almashtiring):

       npm install
       set ADMIN_PASSWORD=sirparol
       npm start

4. Brauzerda: http://localhost:3000

Linux/macOS: `ADMIN_PASSWORD=sirparol npm start`

## Ma'lumotlar
Hammasi `data` papkasida (yoki DATA_DIR): db.json, users.json, uploads. Zaxira nusxa oling.
Server qayta yoqilsa, foydalanuvchilar qaytadan kiradi.

## Internetga joylashdan oldin
- HTTPS (Nginx + certbot) shart, aks holda parollar ochiq uzatiladi.
- Kirish urinishlariga cheklov, asarlarni o'chirish/moderatsiya va to'lov hali yo'q.
- Faqat ruxsat olingan yoki o'zingiz tarjima qilgan kontentni joylang.
