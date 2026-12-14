# แผนที่ Endpoint, การเทียบตัวตน และ Traffic retention

เอกสารนี้อธิบายเครื่องมือวิเคราะห์ทราฟฟิกที่ดักได้ 2 ตัว และการตั้งค่าอายุการเก็บทราฟฟิก ทั้งหมดอ่านข้อมูลจาก Traffic store (`crates/apex-traffic/src/store.rs`) และไม่ส่ง Request ใหม่ไปยังเป้าหมาย

## 1. Traffic surface — แผนที่ Endpoint ของ Host

```
GET /api/traffic/surface?host=api.example.com&limit=100
```

จัดกลุ่ม Exchange ของ Host (ไม่สนตัวพิมพ์เล็ก/ใหญ่) ตาม `(method, url_template)` แล้วเรียงตามจำนวนครั้งที่พบ แต่ละกลุ่มมี

| ฟิลด์ | ความหมาย |
| :--- | :--- |
| `method`, `url_template` | เช่น `GET /users/{id}` |
| `count` | จำนวน Exchange ในกลุ่ม |
| `statuses` | Status code ที่พบทั้งหมด (ไม่ซ้ำ เรียงจากน้อยไปมาก) |
| `sample_ids` | ID ของ Exchange ล่าสุดไม่เกิน 3 รายการ ใช้ต่อกับ `diff-identity` ได้ |
| `last_ts` | เวลาที่พบล่าสุด (Unix seconds) |

`limit` ถูกจำกัดไว้ที่ 1–500 (ค่าเริ่มต้น 100)

## 2. Identity diff — เทียบ Response ระหว่างสองตัวตน

```
POST /api/traffic/diff-identity
{"baseline_id": "<exchange ของผู้ใช้สิทธิ์สูง>", "candidate_id": "<exchange ของผู้ใช้สิทธิ์ต่ำหรือไม่ล็อกอิน>"}
```

ใช้ตรวจ Broken object/function level authorization: ส่ง Request เดียวกันด้วยสองตัวตน แล้วเทียบผลลัพธ์ที่ได้

- `status_changed`, `baseline_status`, `candidate_status`
- `baseline_content_type` / `candidate_content_type`
- `resp_len_delta` และ `body_identical`
- `added_json_keys` / `removed_json_keys` — Key ระดับบนสุดของ JSON ที่ต่างกัน
- `baseline_preview` / `candidate_preview` — 1024 ตัวอักษรแรกของ Body

ถ้า Response ของผู้ใช้สิทธิ์ต่ำได้ `200` และ Body เหมือนหรือใกล้เคียงกับของผู้ใช้สิทธิ์สูง ให้ถือเป็นสัญญาณที่ต้องตรวจต่อ ไม่ใช่หลักฐานยืนยันช่องโหว่

## 3. เครื่องมือของเอเจนต์

ทั้งสองความสามารถเปิดให้เอเจนต์ใช้เป็นเครื่องมือ `traffic_surface` และ `diff_identity` โดยผูกกับเอเจนต์ `pentest`, `worker`, `planner`, `auto` และ `reporter` เป็นค่าเริ่มต้น (แก้ไขได้ในหน้า Tools)

ผลลัพธ์ของทั้งสองเครื่องมือมี Response body ที่ดักมาจากเป้าหมาย จึง **ไม่ได้** อยู่ใน `trusted_tool_names()` เอเจนต์จะเห็นผลลัพธ์ในกรอบ Untrusted data เสมอ เพื่อกัน Prompt injection จากเนื้อหาของเป้าหมาย

## 4. Traffic retention

ตั้งค่า `traffic_retention_days` ผ่าน `PUT /api/settings`

- ช่วงที่รับได้ `0`–`3650` วัน; `0` = เก็บตลอด
- เมื่อบันทึกค่าที่มากกว่า 0 ระบบจะลบ Exchange ที่เก่ากว่าเกณฑ์ทันที พร้อม Body, แถว FTS, Rewrite, Stream message และ Blob reference ใน Transaction เดียว
- **ข้อจำกัด:** การลบเกิดขึ้นครั้งเดียวตอนบันทึก ยังไม่มีงานลบตามรอบเวลา ถ้าต้องการให้ลบต่อเนื่อง ต้องบันทึกค่าซ้ำเป็นระยะ
