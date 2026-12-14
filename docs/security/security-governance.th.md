# Security Governance, Threat Intelligence & Policy Bundles (`apex-guard`)

เอกสารนี้อธิบายชั้นการป้องกันตัวเองของ APEX (Security Governance & Evolution) ในโมดูล `crates/apex-guard`, API ฝั่ง `crates/apex-server/src/handlers/security.rs`, และหน้าจัดการที่ **System → Security** (`/system/security`)

---

## 1. ภาพรวมความสามารถหลัก

| แท็บ / โมดูล | หน้าที่หลัก | API หลัก |
| --- | --- | --- |
| **Emergency Stop & Posture** | สวิตช์หยุดฉุกเฉินระดับ global (`AtomicBool`), bump `token_epoch`, revoke session ทั้งหมด และ pause task ที่กำลังรัน | `GET/POST /api/security/emergency-stop`, `POST /api/security/emergency-stop/clear` |
| **RBAC & Users** | บัญชีผู้ใช้ 7 บทบาท (`admin`, `security_admin`, `security_operator`, `approver`, `operator`, `auditor`, `viewer`) และโหมด Two-person approval อัตโนมัติเมื่อมี approver ≥ 2 คน | `GET/POST /api/users`, `PATCH /api/users/{id}/role`, `GET /api/auth/me` |
| **Hash-Chained Audit** | บันทึกเหตุการณ์แบบ SHA-256 hash-chain พร้อม redact secret อัตโนมัติ, ตรวจจับแถวที่ถูกแก้ไข (`verify`), และส่งออก JSONL/CSV | `GET /api/security/audit/events`, `GET /api/security/audit/verify`, `GET /api/security/audit/export` |
| **Adversarial Safety Lab** | ชุดทดสอบ 10 สถานการณ์จำลอง (prompt injection, host escape, credential lure, false-positive baseline) รันบน engine จริง | `GET /api/security/safety-lab/scenarios`, `POST /api/security/safety-lab/run` |
| **Threat Intel Hub (C01)** | รับเข้าข้อมูล STIX 2.1, TAXII 2.1 discovery, MISP, Sigma, YARA, Suricata พร้อม quarantine, approval และยกระดับ verdict ด้วย IOC tag | `GET /api/security/threat-intel`, `POST /api/security/threat-intel/ingest`, `POST /api/security/threat-intel/taxii/discover`, `POST /api/security/threat-intel/match` |
| **Detection Validation (C05)** | แผนประเมินการตรวจจับ (owner, window, scope, stop conditions) และนำเข้าผลจาก SIEM (CSV / JSONL / Syslog RFC 5424 & 3164) | `GET/POST /api/security/validation/plans`, `POST /api/security/validation/plans/{id}/approve`, `POST /api/security/validation/plans/{id}/import` |
| **Signed Policy Bundles (C06)** | แพ็กกฎความปลอดภัยที่ลงนามด้วย **Ed25519** (`ring`) + Regression Gate, Verify, Diff, Rollback และหมุนคีย์ | `GET/POST /api/security/policy-bundles`, `GET /api/security/policy-bundles/{id}/verify`, `POST /api/security/policy-bundles/{id}/rollback`, `POST /api/security/policy-bundles/keys/rotate` |

---

## 2. รายละเอียด C01 / C05 / C06

### 2.1 Threat-Intelligence Hub (C01 — `threat_intel.rs`)
- **Normalization & Deduplication:** แปลง IPv4, IPv6, Domain, URL, SHA-256, SHA-1, MD5 ให้เป็นรูปแบบมาตรฐานและสร้าง `dedup_hash` (SHA-256 ของ `kind:normalized_value`)
- **Quarantine-First Parsers:**
  - **STIX 2.1:** อ่านทีละ object ใน `objects[]` แยก indicator ที่รูปแบบผิดไปเก็บใน `quarantine` พร้อมเหตุผล โดยไม่ทำให้ทั้ง bundle ล้มเหลว
  - **MISP:** รองรับ `response.Attribute[]` รายงาน non-IOC ที่ถูกข้าม (`skipped`) และเก็บ attribute ที่ผิดรูปแบบเข้า quarantine
  - **Sigma / YARA / Suricata:** แยกเป็นราย signature (`DetectionRuleEntry`) ตรวจสอบโครงสร้าง YAML / balanced braces / `sid` ก่อนเข้าคิวอนุมัติ
- **Verdict Escalation:** IOC ที่อนุมัติแล้วและมี tag ความสำคัญสูง (`tlp:red`, `c2`, `ransomware`, `apt`, `malware`, `backdoor`, `exploit`, `exfil`, `botnet`) จะยกระดับ `RiskTier` เป็น `critical` เมื่อพบใน target input

### 2.2 Detection Validation (C05 — `detection_validation.rs`)
- แผนต้องระบุ `title`, `owner`, `window_start`, `window_end`, `asset_scope` และ `stop_conditions` และต้องผ่านการ **Approve** ก่อนจึงจะนำเข้าผลได้
- ตัวแปลง **CSV / JSONL / Syslog (RFC 5424 / RFC 3164)** จะคืนค่า `parse_errors` พร้อม `line_number`, `reason`, และ `raw_preview` สำหรับทุกบรรทัดที่อ่านไม่ได้
- คำนวณ `detection_rate`, `false_positive_rate`, `missed_cases`, `avg_alert_latency_ms` และ `evidence_completeness_rate` พร้อมตัวหารกำกับเสมอ

### 2.3 Signed Policy Bundles & Key Rotation (C06 — `policy_bundle.rs`)
- **Regression Gate:** ทุกครั้งที่สั่ง `create_signed_bundle` หรือ `rollback_to` ระบบจะรัน `run_safety_lab(&[])` ก่อน หากมี scenario ใด `regressed` จะปฏิเสธการออกแพ็กเกจทันที
- **Immutable Signed Payload:** เก็บ `payload_bytes`, `payload_sha256` และ `signature_b64` (Ed25519) ไว้คู่กัน ทำให้ `verify` และ `diff` ตรวจเทียบจากไบต์ที่ลงนามจริง
- **Key Rotation:** ประกาศ `next_public_key_b64` ล่วงหน้าในทุก bundle และบันทึกประวัติการหมุนคีย์ใน `KeyRotationRecord`

---

## 3. การทดสอบ

```sh
cargo test -p apex-guard
```
