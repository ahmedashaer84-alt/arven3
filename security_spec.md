# ARVEN Firestore Security Specification

## 1. Data Invariants

1. **Published-Only Public Catalog**: Unauthenticated and non-admin visitors may only read `/courses/{courseId}` documents where `isPublished == true`. Draft/hidden courses are readable exclusively by active administrators verified via `/admins/{request.auth.uid}`.
2. **Public Site Settings Singleton**: Only `/siteSettings/public` is publicly readable. Only active administrators may create or update `/siteSettings/public`, and no deletions are permitted.
3. **Write-Only Public Click Analytics**: Visitors may create `/clickEvents/{eventId}` documents ONLY for existing, published courses with a valid `eventType` (`registration_click` or `whatsapp_click`) and exact server timestamp (`request.time`). Visitors may NEVER `get`, `list`, `update`, or `delete` any `clickEvents` document.
4. **UID-Bound Administrator Authorization (Zero Self-Promotion)**: Administrator privileges require an active `/admins/{request.auth.uid}` document (`active == true && role == 'admin'`) plus `request.auth.token.email_verified == true`. No arbitrary user can create or modify `/admins/{uid}`. Only the designated primary administrator email (`ahmedashaer84@gmail.com`) with a verified Google Auth token may execute the one-time UID binding to create their own `/admins/{request.auth.uid}` record.
5. **Public Site Content Singleton (`/siteContent/public`)**: Only `/siteContent/public` is publicly readable for editorial sections (Why Programs, Learning Paths, FAQ). Only verified active administrators may create or update it, and deletions are forbidden.
6. **Strict Schema & Immutability**: Every write is guarded by a standalone `isValid*` helper checking required keys, allowed keys (`hasOnly`), field types, string/array size limits, immutable `createdAt`, and server `request.time`.
7. **Firebase Storage Media Rules (`/storage.rules`)**: Course covers, brand logos, hero media, and SEO images stored under `/arven-media/{folder}/{fileName}` are publicly readable, while uploads/replacements/deletions are strictly limited to verified active administrators (with 5MB max size and image MIME allowlist). Note: `storage.rules` must be published in Firebase Console Storage Rules after enabling Firebase Storage.

---

## 2. The "Dirty Dozen" Adversarial Payloads

| # | Attack Vector | Collection & Operation | Malicious Payload / Context | Expected Result |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Admin Self-Promotion** | `CREATE /admins/{attackerUid}` | Regular verified user (`attacker@example.com`) tries to insert `{ uid: attackerUid, email: "attacker@example.com", role: "admin", active: true, grantedBy: attackerUid, createdAt: serverTime, updatedAt: serverTime }`. | `PERMISSION_DENIED` |
| 2 | **Unverified Email Spoofing** | `CREATE /admins/{spoofUid}` | User token has `email: "ahmedashaer84@gmail.com"` but `email_verified: false`. | `PERMISSION_DENIED` |
| 3 | **Public Read of Unpublished Course** | `GET /courses/draft-course` | Anonymous visitor tries to read a course where `isPublished: false`. | `PERMISSION_DENIED` |
| 4 | **Unscoped Public List Query** | `LIST /courses` | Anonymous visitor queries `collection('courses')` without `where('isPublished', '==', true)` when drafts exist. | `PERMISSION_DENIED` |
| 5 | **Public Course Mutation** | `UPDATE /courses/ai-diploma` | Anonymous or non-admin signed-in user tries to change `price` to `"0$"` or inject a fake `referralUrl`. | `PERMISSION_DENIED` |
| 6 | **Shadow Field Injection on Course** | `CREATE /courses/shadow-course` | Admin sends valid course payload plus an undeclared ghost key `{ isVerifiedPartner: true }`. | `PERMISSION_DENIED` |
| 7 | **Value Poisoning / Resource Exhaustion** | `UPDATE /courses/ai-diploma` | Admin attempts to set `summary` to a 10,000-character string or `highlights` array with 25 items. | `PERMISSION_DENIED` |
| 8 | **Immutable Timestamp Tampering** | `UPDATE /courses/ai-diploma` | Admin attempts to overwrite `createdAt` or send a backdated client timestamp for `updatedAt`. | `PERMISSION_DENIED` |
| 9 | **Public Analytics Exfiltration** | `LIST /clickEvents` & `GET /clickEvents/ev-1` | Anonymous or non-admin user tries to read private click analytics. | `PERMISSION_DENIED` |
| 10 | **Orphaned / Fake Click Event** | `CREATE /clickEvents/ev-fake` | Anonymous user submits a click event referencing `courseId: "non-existent-course"` or an unpublished draft course. | `PERMISSION_DENIED` |
| 11 | **Click Event Timestamp Forgery & Ghost Key** | `CREATE /clickEvents/ev-forge` | Anonymous user submits `createdAt: "2020-01-01T00:00:00Z"` or extra field `ipAddress: "1.2.3.4"`. | `PERMISSION_DENIED` |
| 12 | **Admin PII Scraping & Settings Tampering** | `GET /admins/{otherAdminUid}` & `UPDATE /siteSettings/public` | Non-admin signed-in user tries to read another admin's email record or alter `whatsappNumber` in `/siteSettings/public`. | `PERMISSION_DENIED` |
