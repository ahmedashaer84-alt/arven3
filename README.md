# أحمد الشاعر | ARVEN

موقع منصة البرامج والدبلومات (React 19 + Vite 8 + Tailwind 4 + Firebase).

## التشغيل محليًا
```bash
npm install
npm run dev        # http://localhost:3000
npm run lint       # فحص TypeScript
npm run lint:rules # فحص ثابت لقواعد Firestore
npm run build      # المخرجات في dist/
```
يحتاج Node.js ‏`^20.19` أو `>=22.12` (الموصى به 22، موجود في `.nvmrc`).

## المسارات
- `/` الموقع العام — `/admin` لوحة الإدارة — `/?setup=1` تهيئة أول أدمن وزرع البيانات (مرة واحدة).

## المراجع
- `REPORT-AR.md` تقرير الفحص والتعديلات ونتائج الاختبار.
- `DEPLOY-AR.md` خطوات النشر المجاني وإعداد Firebase.
- `security_spec.md` مواصفات الأمان، و`firestore.rules` / `storage.rules` القواعد.
