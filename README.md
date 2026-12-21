# สมุดรายได้เสริม: ซิงก์มือถือ/คอม

## deploy ครั้งแรก
1. `cd worker && npx wrangler login`
2. `npx wrangler secret put APP_PASSWORD`  (ตั้งรหัสผ่าน ควรยาว 16 ตัวอักษรขึ้นไป)
3. `./deploy.sh`  (ครั้งแรก wrangler จะสร้าง KV ให้ แล้วบอก URL แบบ https://side-income-notebook.<ชื่อบัญชี>.workers.dev)

แก้หน้าเว็บแล้ว deploy ใหม่: `./deploy.sh`

## เปิดใช้ Google login
1. ใน [Google Cloud Console](https://console.cloud.google.com/auth/clients) สร้าง OAuth client ชนิด **Web application**
2. ใส่ URL ของเว็บ (ไม่มี / ปิดท้าย) ในช่อง **Authorized JavaScript origins** (ไม่ต้องใส่ redirect URI)
3. `npx wrangler secret put GOOGLE_CLIENT_ID`  (ค่าที่ลงท้ายด้วย `.apps.googleusercontent.com`)
4. `npx wrangler secret put ALLOWED_EMAIL`  (อีเมลที่อนุญาต ถ้าหลายคนคั่นด้วย `,`)

ปุ่ม Google จะขึ้นเมื่อตั้งครบทั้งสองค่า ใช้คู่กับ Passkey ได้

## วิธีใช้
เปิด URL บนมือถือหรือคอม กรอกรหัสผ่านครั้งเดียวต่อเครื่อง ข้อมูลจะซิงก์อัตโนมัติ
ถ้าสองเครื่องแก้คนละอย่างก่อนซิงก์ หน้าเว็บจะถามว่าจะใช้ฝั่งไหน และดาวน์โหลดไฟล์สำรองให้ก่อนเสมอ
เซิร์ฟเวอร์เก็บข้อมูลก่อนหน้าไว้อีก 1 ชุด (KV key `prev`)
เปิดไฟล์ .html ตรงๆ จากเครื่องยังใช้ได้ แต่จะไม่ซิงก์
