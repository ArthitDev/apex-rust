# ชุดข้อมูลความรู้ (Knowledge Pack)

ชุดข้อมูลการจัดหมวดหมู่ด้านความปลอดภัยขนาดกะทัดรัดและมีเลขเวอร์ชันกำกับ ซึ่งฝังมาในไบนารีของ APEX เพื่อให้ Planner และ Workers มีรหัสอ้างอิงที่คงที่สำหรับใช้วางแผนและอ้างอิงใน Findings และ Facts:

- **`attack`:** เทคนิค MITRE ATT&CK Enterprise (706 รายการ)
- **`wstg`:** รายการทดสอบ OWASP Web Security Testing Guide (133 รายการ)
- **`cwe`:** รายการจุดอ่อน MITRE Common Weakness Enumeration (956 รายการ)
- **`capec`:** รูปแบบการโจมตี MITRE Common Attack Pattern Enumeration and Classification (559 รายการ)

แต่ละรายการประกอบด้วย ID, ชื่อ, หมวดหมู่ (Tactics, หมวด WSTG, CWE abstraction หรือ CAPEC abstraction), คำอธิบายสั้นที่ถูกตัดทอนขนาดโดยสคริปต์ Build, Flag `truncated` เมื่อคำอธิบายถูกตัดทอน และ Canonical URL

## แหล่งที่มาและสัญญาอนุญาต

ไฟล์ข้อมูลถูกสร้างจากแหล่งข้อมูลอย่างเป็นทางการและคงสัญญาอนุญาตของต้นทางไว้ โดยไม่ได้อยู่ภายใต้สัญญาอนุญาต AGPL-3.0 ของรีโพซิทอรีนี้:

| แหล่งข้อมูล | สัญญาอนุญาต | URL ต้นทาง |
| :--- | :--- | :--- |
| `attack` | MITRE ATT&CK Terms of Use | https://github.com/mitre-attack/attack-stix-data |
| `wstg` | CC-BY-SA-4.0 | https://github.com/OWASP/wstg |
| `cwe` | MITRE CWE Terms of Use | https://cwe.mitre.org/data/csv/1000.csv |
| `capec` | MITRE CAPEC Terms of Use | https://capec.mitre.org/data/xml/capec_latest.xml |

ดู [NOTICE](NOTICE) และโฟลเดอร์ [licenses/](licenses/) สำหรับข้อความอ้างอิงและสัญญาอนุญาตฉบับเต็ม

## โครงสร้างไฟล์

- `crates/apex-knowledge/data/attack.json`, `wstg.json`, `cwe.json`, `capec.json`: ข้อมูลรายการที่ฝังในไบนารี (สคริปต์ Build เขียนไฟล์เหล่านี้ที่นี่)
- `knowledge/data/sources.json`: Manifest บันทึก URL ต้นทาง, สัญญาอนุญาต, วันที่ดึงข้อมูล, SHA-256 และจำนวนรายการของแต่ละไฟล์
- `licenses/`: ข้อความสัญญาอนุญาต
- `../scripts/knowledge/build.py`: สคริปต์สำหรับสร้างข้อมูล

## การสร้างข้อมูลใหม่ (Rebuilding)

```sh
python3 scripts/knowledge/build.py
python3 scripts/knowledge/build.py --sources capec   # อัปเดตเฉพาะแหล่งข้อมูลที่ระบุ
```

สคริปต์จะดาวน์โหลดข้อมูลจากแหล่งอย่างเป็นทางการ เขียนไฟล์ JSON ทั้งสี่ลง `crates/apex-knowledge/data/` (ที่ที่ไบนารี Embed) เขียน `sources.json` ใหม่ และอัปเดตไฟล์สัญญาอนุญาต ข้อมูลที่สร้างขึ้นจะถูก Commit ลงในรีโพซิทอรีเพื่อให้ไบนารีไม่ต้องเชื่อมต่ออินเทอร์เน็ตขณะทำงาน

## การใช้งาน

เครื่องมือ `knowledge_lookup` (แบบอ่านอย่างเดียว) พร้อมใช้งานสำหรับทั้ง Planner และ Workers โดยรับพารามิเตอร์ `source`, `query` (เช่น ID อย่าง `T1190`, `WSTG-ATHN-01`, `CWE-79`, `CAPEC-66` หรือคำค้นหา) และ `limit` (ไม่บังคับ ค่าเริ่มต้น 5 สูงสุด 20) เครื่องมือนี้จะอ่านจากชุดข้อมูลที่ฝังอยู่ในไบนารีเท่านั้น ไม่มีการเรียกเครือข่าย

## สิ่งที่ชุดข้อมูลนี้ไม่ใช่

- ไม่ใช่ Training corpus, Fine-tuning dataset หรือ RAG dump
- ไม่มี Exploit code, Writeup ของ Lab หรือข้อมูลเฉพาะผู้ขาย
- ไม่ใช่แหล่งข้อมูล Feed ที่เปลี่ยนแปลงรายวัน (เช่น CISA KEV, NVD, OSV) ซึ่งควรอยู่ในเลเยอร์ที่ดึงข้อมูลขณะรัน
- คำอธิบายถูกจำกัดความยาวเพื่อให้เหมาะกับ Tool output; หากต้องการเนื้อหาฉบับเต็มให้เปิดจาก URL ของรายการนั้น
