# การจัดเก็บ Task Archive บน Object Storage (`S3`)

โดยค่าเริ่มต้น Task Archives จะถูกเก็บบนดิสก์ในเครื่อง Backend เสริมที่รองรับ S3 ช่วยย้ายแพ็กเกจ Task ที่ปิดแล้ว (Cold packages) ไปยัง Object Storage โดยยังคงฟังก์ชัน Archive, Restore และ Delete ไว้ครบถ้วน ทั้งนี้ Workspace ที่กำลังทำงานและ PostgreSQL ยังคงอยู่บนเครื่องท้องถิ่นเสมอ

## การตั้งค่า

ใช้ Private Bucket และแยก Prefix สำหรับแต่ละการติดตั้ง พร้อมเปิดการเข้ารหัสฝั่งเซิร์ฟเวอร์ (SSE) ที่ Bucket ให้ตรงกัน:

```dotenv
APEX_ARCHIVE_STORAGE=s3
APEX_ARCHIVE_S3_ENDPOINT=https://s3.us-east-1.amazonaws.com
APEX_ARCHIVE_S3_REGION=us-east-1
APEX_ARCHIVE_S3_BUCKET=your-apex-archives
APEX_ARCHIVE_S3_PREFIX=apex/tasks
APEX_ARCHIVE_S3_SSE=AES256
```

| ตัวแปร | ความหมาย |
| :--- | :--- |
| `APEX_ARCHIVE_STORAGE` | `local` (ค่าเริ่มต้น) หรือ `s3` |
| `APEX_ARCHIVE_S3_ENDPOINT` | Origin แบบ HTTPS (อนุญาต Loopback HTTP เฉพาะการทดสอบในเครื่อง) |
| `APEX_ARCHIVE_S3_REGION` | Signing region (ค่าเริ่มต้น `us-east-1`) |
| `APEX_ARCHIVE_S3_BUCKET` | ชื่อ Bucket (จำเป็น) |
| `APEX_ARCHIVE_S3_PREFIX` | Prefix ของ Object (ค่าเริ่มต้น `apex/tasks`) |
| `APEX_ARCHIVE_S3_SSE` | `AES256` (ค่าเริ่มต้น SSE-S3) หรือ `aws:kms` (SSE-KMS) — ไม่มีโหมดไม่เข้ารหัส |
| `APEX_ARCHIVE_S3_KMS_KEY_ID` | KMS Key ARN ฉบับเต็ม (ใช้ได้เฉพาะกับ `aws:kms`) |
| `APEX_ARCHIVE_S3_ACCESS_KEY_ID` / `SECRET_ACCESS_KEY` / `SESSION_TOKEN` | Credential เฉพาะทาง (หากไม่ตั้งจะใช้ AWS SDK default credential chain เช่น EC2/ECS role) |
| `APEX_ARCHIVE_S3_PATH_STYLE` | `true` สำหรับเซิร์ฟเวอร์แบบ Path-style (เช่น MinIO) |

## การเข้ารหัส สิทธิ์ และ Credential Isolation

- ทุกการอัปโหลดจะระบุ SSE ชัดเจน และขั้นตอนตรวจสอบจะเช็กทั้ง `HEAD` metadata (โหมด SSE และ KMS Key ARN), ขนาดไฟล์ และ **SHA-256 readback เต็มไฟล์** ก่อนยอมรับ Object
- Principal ต้องมีสิทธิ์ Put, Read (HEAD + ranged GET), Delete, Multipart upload/abort, `s3:DeleteObjectVersion` (สำหรับ Bucket ที่เปิด Versioning) และ `kms:GenerateDataKey`/`kms:Decrypt` หากใช้ KMS
- **Environment scrubbing:** ตอนเริ่มเซิร์ฟเวอร์ Archive client จะจับค่า Credential ก่อนแล้วลบตัวแปร AWS/Archive keys ออกจาก Process environment เพื่อไม่ให้ Agent shell หรือ MCP สืบทอดค่านั้นไปได้ และปฏิเสธ HTTP Redirects ทุกชนิด (รวมถึง 307/308)

## วงจรชีวิต (Lifecycle) และการกู้คืนเมื่อถูกขัดจังหวะ

1. **Archive** เก็บข้อมูลจากฐานข้อมูลของงานเป็น `snapshot.json` ในไฟล์ `.tar.gz` จำกัดขนาด JSON ที่ 1 GiB แพ็กเกจรวมไฟล์และโฟลเดอร์ว่างจาก `tasks/<id>`, `spill/tasks/<id>` และบันทึกใน `transcripts` ที่ขึ้นต้นด้วย `exp<exploration_id>-` ของงานนี้ โดยเก็บต้นฉบับไว้ที่เดิม ระบบอ่านไฟล์กลับและตรวจ SHA-256 ก่อนบันทึกผลลง PostgreSQL หากเปิด S3 จะตรวจสำเนาบน S3 ด้วย
2. **Restore** ตรวจขนาดและ SHA-256 แล้วกู้ไฟล์ที่ขาดก่อนคืนแถวข้อมูลในธุรกรรมเดียว เมื่อสำเร็จจึงลบไฟล์และปิดรายการ หากการลบไฟล์ล้มเหลว การลองใหม่จะทำเฉพาะขั้นตอนที่เหลือ
3. **Delete** ตรวจความสัมพันธ์ของข้อมูลก่อนลบไฟล์ หากลบไฟล์ไม่ได้จะย้อนธุรกรรมและบันทึกสถานะ `delete_failed` เพื่อลองใหม่
4. หากการยืนยันธุรกรรมตอนจัดเก็บขาดการเชื่อมต่อ อาจมีแพ็กเกจที่ไม่มีรายการอ้างอิงเหลืออยู่ ระบบเก็บสำเนานี้ไว้เพื่อป้องกันข้อมูลสูญหาย

## การกู้ไฟล์

- ระบบยอมรับไฟล์เดิมที่มีเนื้อหาตรงกับสำเนาและคงไฟล์อื่นที่เพิ่มภายหลังไว้ หากพบชื่อซ้ำแต่เนื้อหาต่างกัน ระบบแจ้งตำแหน่งและเก็บแพ็กเกจไว้ให้ลองใหม่
- ระบบรองรับไฟล์ปกติและไดเรกทอรีลึกไม่เกิน 128 ระดับ ถ้าพบลิงก์หรือไฟล์พิเศษในโฟลเดอร์ของงานจะหยุดเก็บข้อมูล ไฟล์ที่สร้างใหม่ใช้สิทธิ์เฉพาะเจ้าของ
- แพ็กเกจเก่าที่มีเฉพาะ `snapshot.json` ยังกู้ข้อมูลฐานข้อมูลได้ หากการกู้คืนหยุดกลางทาง ไฟล์ที่สร้างสำเร็จแล้วอาจอยู่บนดิสก์ การลองใหม่จะตรวจเนื้อหาก่อนดำเนินการต่อ

## การทดสอบการเชื่อมต่อ

รัน `apex-archive-check` (หรือ `go run ./cmd/apex-archive-check`) เพื่อทดสอบอัปโหลด ตรวจสอบ SHA-256 ดาวน์โหลด และลบ Object ทดสอบขนาดเล็กโดยไม่แตะต้องข้อมูล Task จริง
