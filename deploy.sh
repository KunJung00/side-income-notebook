#!/bin/sh
# คัดลอกหน้าเว็บล่าสุดเข้า public/ แล้ว deploy ขึ้น Cloudflare
set -e
cd "$(dirname "$0")"
cp "../สมุดรายได้เสริม.html" public/index.html
npx wrangler deploy
