# สารบัญเอกสารโปรเจกต์ `apex` (Documentation Index)

รวมเอกสารทางเทคนิค คู่มือการติดตั้ง สถาปัตยกรรม และแนวทางปฏิบัติทั้งหมดของโปรเจกต์ `apex`

[กลับหน้าหลัก (EN)](../README.md) · [กลับหน้าหลัก (TH)](../README.th.md)

---

| โฟลเดอร์ | เนื้อหา |
| --- | --- |
| [getting-started](getting-started/) | คู่มือติดตั้งและสื่อแนะนำ |
| [architecture](architecture/) | โครงสร้างระบบและรายงานตรวจ API |
| [operations](operations/) | การดูแลระบบและการสำรองข้อมูล |
| [security](security/) | การแยกสภาพแวดล้อมและการกำหนดสิทธิ์ |
| [traffic](traffic/) | เอกสารเกี่ยวกับข้อมูลการรับส่งและหลักฐาน |
| [integrations](integrations/) | การเชื่อมต่อและส่วนเสริม |
| [examples](examples/) · [assets](assets/) | ไฟล์ตัวอย่างและภาพประกอบ |

## 1. เริ่มต้นใช้งานและภาพรวม (Getting Started)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`README.th.md`](../README.th.md) | ภาพรวมโปรเจกต์ สถาปัตยกรรมกราฟคู่ และความสามารถหลัก |
| [`INSTALL.th.md`](getting-started/INSTALL.th.md) | คู่มือการติดตั้ง การตั้งค่าเริ่มต้น และการแก้ปัญหาที่พบบ่อย |
| [`CONTRIBUTING.th.md`](../CONTRIBUTING.th.md) | แนวทางการร่วมพัฒนาและมาตรฐานโค้ด |
| [`SECURITY.th.md`](../SECURITY.th.md) | โมเดลความปลอดภัยและการรายงานช่องโหว่ |
| [`RSI.th.md`](integrations/RSI.th.md) | ระบบการเรียนรู้และปรับปรุงตนเอง (Recursive Self-Improvement) |
| [`install-video-script.th.md`](getting-started/install-video-script.th.md) | สคริปต์วิดีโอแนะนำการติดตั้ง |

---

## 2. สถาปัตยกรรมและการปฏิบัติการ (Architecture & Operations)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`ARCHITECTURE.th.md`](architecture/ARCHITECTURE.th.md) | แผนผังสถาปัตยกรรมระดับโค้ด, การเชื่อม Live Agent Tools และ Trust boundaries |
| [`FRONTEND_PARITY_REPORT.md`](architecture/FRONTEND_PARITY_REPORT.md) | รายงานตรวจความสอดคล้อง API/SSE/Branding ระหว่าง `web/` กับ `apex-server` |
| [`OPS.th.md`](operations/OPS.th.md) | การปฏิบัติการ ลำดับความสำคัญของการตั้งค่า การสำรองข้อมูล และการหมุนเวียนกุญแจ |
| [`local-systemd-deployment.th.md`](operations/local-systemd-deployment.th.md) | การติดตั้งและรันด้วย systemd บนเครื่องเซิร์ฟเวอร์ |
| [`task-archive-storage.th.md`](operations/task-archive-storage.th.md) | การจัดเก็บและกู้คืน Task archive |
| [`context-telemetry.th.md`](operations/context-telemetry.th.md) | ระบบเก็บข้อมูล Telemetry ของบริบท LLM |
| [`maas-cache-affinity.th.md`](operations/maas-cache-affinity.th.md) | การจัดการ Cache affinity สำหรับ MaaS / LLM Providers |
| [`turbo-and-dreamer.th.md`](operations/turbo-and-dreamer.th.md) | Turbo mode (อนุมัติ `ask` อัตโนมัติพร้อม Audit) และ Dreamer (รวบรวมความจำของ Task) |
| [`quickstart.th.md`](operations/quickstart.th.md) | เริ่มต้นแบบ All-in-One ด้วย `docker-compose.quickstart.yml` และ `scripts/quickstart.sh` |
| [`SEMANTIC_MEMORY_AND_WHITEBOX.th.md`](architecture/SEMANTIC_MEMORY_AND_WHITEBOX.th.md) | Semantic Memory ข้าม Task (`crates/apex-db/src/semantic_memory.rs`, `crates/apex-agent/src/semantic_memory.rs`) และการเชื่อมโยง White-Box กับทราฟฟิกจริง (`crates/apex-agent/src/source_surface.rs`) |

---

## 3. Sandbox, ความปลอดภัย และการควบคุมขอบเขต (Isolation & Guardrails)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`SANDBOX.th.md`](security/SANDBOX.th.md) | สถาปัตยกรรม Container Sandbox และข้อจำกัด Egress สำหรับการทดสอบในเครื่อง |
| [`sandbox-runtime-evaluation.th.md`](security/sandbox-runtime-evaluation.th.md) | การประเมิน Sandbox Runtime แบบต่างๆ |
| [`bubblewrap-backend-plan.th.md`](security/bubblewrap-backend-plan.th.md) | แผนการรองรับ Bubblewrap backend |
| [`MCP-CONTAINERS.th.md`](security/MCP-CONTAINERS.th.md) | การรัน MCP servers ภายในคอนเทนเนอร์ |
| [`network-access.th.md`](security/network-access.th.md) | การควบคุมการเข้าถึงเครือข่ายและ Egress |
| [`managed-execution-scope-and-audit.th.md`](security/managed-execution-scope-and-audit.th.md) | ขอบเขตการรันแบบควบคุมและการตรวจสอบย้อนหลัง (Audit) |
| [`security-governance.th.md`](security/security-governance.th.md) | RBAC, Emergency Stop, Threat-Intel Hub (C01), Detection Validation (C05) และ Ed25519 Policy Bundles (C06) |
| [`runtime-script-targets.th.md`](security/runtime-script-targets.th.md) | การตรวจสอบเป้าหมายในสคริปต์ขณะรัน |
| [`operator-advisory-review.th.md`](security/operator-advisory-review.th.md) | ระบบรีวิวและอนุมัติคำแนะนำโดย Operator |

---

## 4. ระบบทราฟฟิกและหลักฐาน (Traffic Proxy & Evidence)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`vulnerability-traffic-evidence.th.md`](traffic/vulnerability-traffic-evidence.th.md) | การผูกหลักฐานทราฟฟิกเข้ากับช่องโหว่ (Findings) |
| [`traffic-har.th.md`](traffic/traffic-har.th.md) | การบันทึกและส่งออกทราฟฟิกในรูปแบบ HAR |
| [`traffic-rewrite-rules.th.md`](traffic/traffic-rewrite-rules.th.md) | กฎการแก้ไขทราฟฟิกอัตโนมัติ (Rewrite rules) |
| [`traffic-tamper-hooks.th.md`](traffic/traffic-tamper-hooks.th.md) | การเขียน Tamper hooks ด้วย HookVM |
| [`traffic-socks5.th.md`](traffic/traffic-socks5.th.md) | การใช้งาน SOCKS5 proxy |
| [`traffic-socks5-udp.th.md`](traffic/traffic-socks5-udp.th.md) | การรองรับ SOCKS5 UDP relay |
| [`traffic-transparent.th.md`](traffic/traffic-transparent.th.md) | โหมด Transparent proxy |
| [`scanner-user-agent.th.md`](traffic/scanner-user-agent.th.md) | การกำหนด User-Agent สำหรับเครื่องมือสแกน |
| [`traffic-surface-and-identity-diff.th.md`](traffic/traffic-surface-and-identity-diff.th.md) | แผนที่ Endpoint ที่ดักได้, การเทียบ Response ระหว่างตัวตน และ Traffic retention |

---

## 5. เอเจนต์ เครื่องมือเสริม และการเชื่อมต่อ (Agents & Integrations)

| เอกสาร | รายละเอียด |
| :--- | :--- |
| [`browser-navigation.th.md`](integrations/browser-navigation.th.md) | การควบคุมเบราว์เซอร์และการสลับมือกับ Operator |
| [`chat-bridge.th.md`](integrations/chat-bridge.th.md) | การเชื่อมต่อ Chat Bridge (เช่น Telegram) |
| [`ghidra.th.md`](integrations/ghidra.th.md) | การวิเคราะห์ไบนารีด้วย Ghidra sidecar |
| [`ci-cd-sarif.md`](integrations/ci-cd-sarif.md) | SARIF 2.1.0 export, `apex scan`, GitHub Action และ Webhook CI/CD (English) |
| [`ci-cd-sarif.th.md`](integrations/ci-cd-sarif.th.md) | SARIF 2.1.0 export, `apex scan`, GitHub Action และ Webhook CI/CD (ไทย) |
| [`rsi-lessons.th.md`](integrations/rsi-lessons.th.md) | การจัดการบทเรียน (Lessons) จากการทำงานของ Agent |
| [`ai-pr-review-technology.th.md`](architecture/ai-pr-review-technology.th.md) | แนวคิดและเทคโนโลยี AI PR Review |

---

## 6. เอกสารประจำโมดูลย่อย (Module Docs)

- **Egress Guard:** [`egress-guard/README.th.md`](../egress-guard/README.th.md)
- **Hardening:** [`hardening/README.th.md`](../hardening/README.th.md)
- **Knowledge Base (ATT&CK / CWE / WSTG / CAPEC):** [`knowledge/README.th.md`](../knowledge/README.th.md)
- **Side Question:** [`sidequestion/README.th.md`](../sidequestion/README.th.md) · [`CONTEXT_BUDGET.th.md`](../sidequestion/CONTEXT_BUDGET.th.md) · [`VALIDATION.th.md`](../sidequestion/VALIDATION.th.md)
- **Wordlists:** [`wordlists/README.th.md`](../wordlists/README.th.md)
- **Scripts:** [`benchmark`](../scripts/benchmark/README.th.md) · [`sql`](../scripts/sql/README.th.md) · [`submission_review`](../scripts/submission_review/README.th.md)
