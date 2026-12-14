# Turbo mode และ Dreamer

ทั้งสองความสามารถเพิ่มมาใน Migration `0032_task_turbo_and_dreamer.sql` และตั้งค่าได้ทีละ Task

## 1. Turbo mode

Turbo mode ลดการรอ Operator อนุมัติในงานที่ไว้ใจขอบเขตแล้ว

```
POST  /api/tasks        {"description": "...", "goal": "...", "turbo": true}
PATCH /api/tasks/{id}   {"turbo": true}
```

| พฤติกรรม | Turbo ปิด (ค่าเริ่มต้น) | Turbo เปิด |
| :--- | :--- | :--- |
| Intercept rule action `ask` | รอ Operator อนุมัติใน Pending | อนุมัติอัตโนมัติทันที |
| Intercept rule action `block` / `deny` | บล็อก | **ยังบล็อก** |
| Target gate และ Scope | บังคับใช้ | **ยังบังคับใช้** |
| Operator block domains/CIDRs | บังคับใช้ | **ยังบังคับใช้** |

ทุกครั้งที่ Turbo อนุมัติแทน ระบบยังเขียนแถวลง `intercept_pending` โดยตั้ง `status='allowed'`, `decided_at=NOW()` และ `decided_by='turbo'` จึงตรวจย้อนหลังได้ว่าคำขอใดผ่านโดยไม่มีคนอนุมัติ

> ข้อควรระวัง: กฎ `ask` ในตัวระบบ เช่น การโหลด pickle จากเป้าหมาย หรือการติดตั้งแพ็กเกจจาก Index ภายนอก จะถูกอนุมัติอัตโนมัติด้วย ใช้ Turbo เฉพาะกับ Task ที่ยอมรับความเสี่ยงนี้ได้ และตรวจ Audit (`decided_by='turbo'`) เป็นระยะ

## 2. Dreamer — รวบรวมความจำของ Task (เปิดเองต่อ Task)

Dreamer รวบรวม Activity ใหม่ของ Task (`tool_result`, `result`, `fact`, `finding`) ให้เป็น Batch เพื่อใช้ทบทวนหรือสรุปต่อภายหลัง

| Endpoint | หน้าที่ |
| :--- | :--- |
| `GET /api/tasks/{id}/dreamer` | อ่านสถานะ (`enabled`, `revision`, `cursor_id`, `passes_today`, `last_run_at`, `last_error`) |
| `PUT /api/tasks/{id}/dreamer` `{"enabled": true}` | เปิด/ปิด (เพิ่ม `revision` ทุกครั้ง) |
| `GET /api/tasks/{id}/dreamer/batches` | รายการ Batch ล่าสุด (สูงสุด 50) |
| `POST /api/tasks/{id}/dreamer/run` | รันหนึ่งรอบ |

การทำงานของหนึ่งรอบ

1. อ่าน Activity ที่ยังไม่เคยถูกรวบรวม สูงสุด 100 รายการ (ตัด Summary ไว้ 200 ตัวอักษร)
2. คำนวณ SHA-256 จาก ID และ Summary เป็น `input_hash`; `task_dreamer_batches` มี Unique `(task_id, input_hash)` จึงไม่สร้าง Batch ซ้ำสำหรับ Input เดิม
3. เก็บ Candidate ที่มี Summary ไม่เกิน 12 รายการใน `payload` และบันทึกว่า Activity เหล่านั้นถูกรวบรวมแล้ว (`task_dreamer_activity`)
4. อัปเดต `cursor_id`, `passes_today` (นับใหม่ทุกวัน) และ `last_run_at` ใน Transaction เดียวกัน

Trigger `invalidate_dreamer_lease` จะเพิ่ม `revision` และล้าง Lease เมื่อ Task ที่กำลังรันถูก Pause, เข้าคิว, เปลี่ยนสถานะ, ถูกลบ หรือถูก Archive

### ข้อจำกัดปัจจุบัน

- ยังไม่มีตัวจัดตารางเบื้องหลัง ต้องเรียก `POST .../dreamer/run` เอง
- Endpoint `run` ยังไม่ตรวจค่า `enabled` จึงรันได้แม้ปิดอยู่
- หนึ่งรอบไม่เรียก LLM ผลลัพธ์เป็นการคัด Candidate แบบกำหนดแน่นอน (Deterministic) ยังไม่ใช่การสรุปความ
- คอลัมน์ Budget (`input_tokens`, `output_tokens`) มีไว้รองรับการสรุปด้วย LLM ในอนาคต ปัจจุบันยังไม่ถูกเพิ่มค่า
