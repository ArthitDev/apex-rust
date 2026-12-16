<p align="center">
  <img src="docs/assets/apex-logo.png" width="160" alt="โลโก้ APEX">
</p>

<h1 align="center">APEX</h1>

<p align="center">
  แพลตฟอร์มเอเจนต์หลายตัวสำหรับประเมินความปลอดภัยระบบที่<strong>ได้รับอนุญาต</strong> ติดตั้งบนเซิร์ฟเวอร์ของคุณเอง และย้อนดูหลักฐานของทุกข้อค้นพบได้
</p>

<p align="center">
  <a href="https://github.com/dek1billiontoken/apex/actions/workflows/ci.yml"><img src="https://github.com/dek1billiontoken/apex/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--only-blue" alt="License: AGPL-3.0-only"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/github/v/tag/dek1billiontoken/apex?label=release" alt="Latest release"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <a href="docs/README.md">สารบัญเอกสาร</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="CONTRIBUTING.th.md">คู่มือผู้ร่วมพัฒนา</a> · <a href="SECURITY.th.md">นโยบายความปลอดภัย</a>
</p>

---

APEX ใช้ทีมเอเจนต์ LLM ทดสอบเป้าหมายที่คุณได้รับอนุญาต Planner แตกเป้าหมายออกเป็น Intent, Worker ลงมือทำใน Sandbox ที่แยกจากกัน และทุก Request ที่ส่งออกไปจะผ่าน Recording Proxy ข้อค้นพบแต่ละข้อจึงผูกกับทราฟฟิก ไฟล์ และเหตุผลที่รองรับ ผู้ตรวจสอบตรวจผลได้เองโดยไม่ต้องเชื่อตามที่เอเจนต์บอก

ฝั่งเซิร์ฟเวอร์เป็น Rust workspace (edition 2024) บน PostgreSQL ส่วนแดชบอร์ดใช้ Next.js 16 และ React 19 โครงการนี้เริ่มจากการนำ [ARTEX](https://github.com/BaaRai/ARTEX) มาเขียนใหม่ด้วย Rust

> [!IMPORTANT]
> ใช้ APEX กับระบบที่คุณเป็นเจ้าของหรือได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น หากพบช่องโหว่ใน APEX ให้รายงานแบบไม่เปิดเผยตาม[นโยบายความปลอดภัย](SECURITY.th.md)

![แดชบอร์ด APEX](docs/assets/dashboard.png)

## ความสามารถหลัก

**เอเจนต์และการวางแผน**
- บทบาท Planner, Worker, Main agent และ Reporter พร้อมงบโทเคน/จำนวนรอบต่อ Task และต่อ Intent
- ชุดเครื่องมือฝั่งเซิร์ฟเวอร์สำหรับรันจริง (`role_tools` ใน [`agent_tools.rs`](crates/apex-server/src/agent_tools.rs), [`agent_tools_extra.rs`](crates/apex-server/src/agent_tools_extra.rs), [`agent_builtin_tools.rs`](crates/apex-server/src/agent_builtin_tools.rs) และ [`tool_registry.rs`](crates/apex-server/src/tool_registry.rs)) ครอบคลุม Exploration graph/เป้าหมาย, Assets/ขอบเขต, Task brief, Leases, ข้อมูลรับรอง, Coverage, `network_access`, `ask_operator`, Trace/Digest/Knowledge, Ingest/Ghidra, White-box/Memory, Skills, ทราฟฟิก และ MCP
- Mentor ช่วยดึง Worker ที่วนซ้ำ (Poll, Failure, Repeat loop) กลับมาก่อนที่ Guard จะหยุดงาน
- กราฟคู่: **Asset graph** ที่ใช้ร่วมกันข้าม Task และ **Exploration graph** ที่บันทึกประวัติของแต่ละ Task ([สถาปัตยกรรม](docs/architecture/ARCHITECTURE.th.md))
- ฝังฐานความรู้ MITRE ATT&CK, OWASP WSTG, CWE และ CAPEC มาในตัว พร้อม [Skills](skills/) สำหรับ Recon, SAST, Nuclei, Ghidra, REA และอื่นๆ

**การควบคุมและความปลอดภัย**
- Target gate และการอนุมัติขอบเขต: Host นอกขอบเขตถูกปฏิเสธก่อนเครื่องมือจะทำงาน
- กฎ Intercept (`allow` / `ask` / `deny`) ให้ Operator อนุมัติ และ **Turbo mode** ที่บันทึก Audit สำหรับการรันแบบไม่มีคนเฝ้า
- Sandbox ของ Worker บน Docker หรือ Kubernetes พร้อมนโยบาย Egress และขอบเขตกั้นผลลัพธ์ที่ไม่น่าเชื่อถือจากเครื่องมือ
- Endpoint ของ LLM, Embedding และ Proxy ป้องกัน SSRF: ที่อยู่ภายในต้องระบุใน `APEX_LLM_PRIVATE_ENDPOINTS` ก่อน

**ทราฟฟิกและหลักฐาน**
- Recording proxy แบบ HTTP(S)/MITM และ SOCKS5 พร้อม Replay, ส่งออก HAR, กฎ Rewrite และ Tamper hooks
- แผนที่ Endpoint ที่ดักได้ และการเทียบ Response ระหว่างตัวตนสำหรับทดสอบสิทธิ์การเข้าถึง
- ข้อค้นพบผูกกับหลักฐานและ Exchange ที่ดักได้ ส่งออกรายงาน Markdown และ **SARIF 2.1.0**

**ความจำและ White-box**
- Semantic memory ข้าม Task เก็บข้อค้นพบและบทเรียน ใช้ Embedder ในเครื่องเป็นค่าเริ่มต้น
- ดึง Route จากซอร์สโค้ด (Express, Next.js, FastAPI/Flask, Axum/Actix, Gin/Echo/Fiber, Spring Boot) มาเทียบกับทราฟฟิกจริง เพื่อหาจุดบอดและ Endpoint ที่ไม่มีในโค้ด

**การปฏิบัติการ**
- `apex scan` และ GitHub Action สำหรับกั้น CI/CD ตามข้อค้นพบ
- Task archive เก็บบนดิสก์หรือ S3-compatible ตรวจ SHA-256 ก่อนใช้งาน
- การแจ้งเตือน (รวม Microsoft Teams), Chat bridge, สรุปงานด้วย Dreamer และลบทราฟฟิกเก่าตามรอบ

## เริ่มต้นใช้งาน

ต้องมี Docker พร้อม Compose และพอร์ต `8787` (แดชบอร์ด/API) กับ `8788` (Recording proxy) ต้องว่าง

```sh
scripts/quickstart.sh              # build และเปิดระบบ (ครั้งแรกใช้เวลาสักพัก)
scripts/quickstart.sh --ollama     # ใช้ Ollama บนเครื่อง host เป็น LLM
scripts/quickstart.sh --down       # ปิดระบบ
```

1. เปิด <http://127.0.0.1:8787>
2. กรอก One-time setup token: `grep '^APEX_SETUP_TOKEN=' .env.quickstart`
3. ตั้งรหัสผ่าน Operator แล้วเลือกโมเดลที่ **System → LLM** และสร้าง Task แรก

Quickstart เปิดพอร์ตเฉพาะ Loopback และเก็บความลับไว้ใน `.env.quickstart` (ห้าม commit) การติดตั้งแบบใช้งานจริงด้วย `docker-compose.yml` ดูได้ที่[คู่มือติดตั้ง](docs/getting-started/INSTALL.th.md) [คู่มือ Quickstart](docs/operations/quickstart.th.md) และ[คู่มือปฏิบัติการ](docs/operations/OPS.th.md)

### รันจากซอร์สโค้ด

```sh
cargo run --bin apex -- -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788   # Backend
cd web && npm ci && npm run dev                                      # แดชบอร์ดที่ :5173
```

`./dev.sh` เปิดทั้งสองอย่างพร้อมกัน Backend ต้องใช้ PostgreSQL ตั้งค่าด้วย `APEX_PG_DSN` หรือตัวแปร `APEX_PG_*` (ดูหัวข้อลำดับความสำคัญของการตั้งค่าใน[คู่มือปฏิบัติการ](docs/operations/OPS.th.md))

## โครงสร้างโปรเจกต์

| ตำแหน่ง | เนื้อหา |
| --- | --- |
| `crates/apex-cli` | ไบนารี `apex` และคำสั่ง `apex scan` สำหรับ CI |
| `crates/apex-server` | Axum HTTP API, Orchestration, Agent session, Tool registry |
| `crates/apex-agent` | Planner, Worker, Main agent, Tools, Mentor, Semantic memory, การดึง Route จากซอร์ส |
| `crates/apex-db` | การจัดเก็บ PostgreSQL, `schema.sql` และ `migrations/` แบบเพิ่มอย่างเดียว |
| `crates/apex-traffic` | Recording/MITM/SOCKS5 proxy, Replay, ที่เก็บ Raw TCP/UDP |
| `crates/apex-sandbox`, `apex-runner`, `apex-egress-proxy` | การรัน Worker บน Docker/Kubernetes และนโยบาย Egress |
| `crates/apex-guard`, `apex-intercept` | Target gate และ Approval hooks |
| `crates/apex-report`, `apex-evidence` | รายงาน, ส่งออก SARIF และที่เก็บหลักฐาน |
| `crates/apex-knowledge` | ฐานความรู้ ATT&CK / WSTG / CWE / CAPEC ที่ฝังในตัว |
| `web/` | แดชบอร์ด Next.js รองรับ 7 ภาษา |
| `skills/`, `docs/`, `deploy/`, `scripts/` | Skills ของเอเจนต์, เอกสาร (ส่วนใหญ่ภาษาไทย), ไฟล์ Deploy, สคริปต์ปฏิบัติการ |

## การพัฒนา

โค้ด Rust มีส่วนที่ใช้ได้เฉพาะ Unix จึงต้อง build และทดสอบบน Linux หรือในคอนเทนเนอร์

```sh
scripts/verify.sh                 # ชุดเดียวกับ CI; --full เพิ่ม workspace tests และ web build
cargo check --workspace --tests
cargo test -p apex-server --lib
cargo test --workspace            # ตั้ง APEX_TEST_DATABASE_URL เพื่อรวมเทสต์ PostgreSQL
node scripts/verify-roadmap.mjs --mode repo
```

**การทดสอบ Live Sandbox และข้อจำกัด Egress:** เมื่อเปิด `APEX_SANDBOX=required` คอนเทนเนอร์ `apex-egress-<id>` จะรับค่า `APEX_NEVER_CIDRS` จาก `proxy_never_list` ([`docker.rs`](crates/apex-sandbox/src/docker.rs)) ซึ่งบล็อก `egress-net`, `apex-task-<id>`, Gateway ของ Docker bridge, RFC 1918, Loopback, Link-local และ Metadata แม้ว่าจะอนุมัติใน Task Scope แล้วก็ตาม ดังนั้นคอนเทนเนอร์เป้าหมายในเครื่องที่ต่อเข้ากับ `egress-net` จะยังถูกปฏิเสธโดยออกแบบ ให้ใช้ Task แบบไม่มีเป้าหมาย (Targetless) เพื่อทดสอบ Planner/Worker และการเชื่อม Tool จริง (ไม่มี Unknown tools) หรือใช้เป้าหมายที่ได้รับอนุญาตซึ่งอยู่นอกเครือข่าย Docker และช่วง CIDR ต้องห้ามใน Task Scope สำหรับทดสอบ HTTP/Banner จริง และห้ามลดความเข้มงวดของ `APEX_NEVER_CIDRS` หรือนโยบาย Egress เพื่อทำ Demo ในเครื่อง (ดู [Sandbox](docs/security/SANDBOX.th.md) และ [ปฏิบัติการ](docs/operations/OPS.th.md))

ฝั่งเว็บต้องใช้ Node.js 20 ขึ้นไป

```sh
cd web
npm ci
npm run test:i18n
npx next typegen && npx tsc --noEmit
npm run test:e2e                  # Playwright ใช้ API response จำลอง
```

กติกาการร่วมพัฒนา (Migration แบบเพิ่มอย่างเดียว, คีย์ i18n, ขั้นตอนออกรุ่น) อยู่ใน [AGENTS.md](AGENTS.md) และ [CONTRIBUTING.th.md](CONTRIBUTING.th.md)

## เอกสาร

| หัวข้อ | คู่มือ |
| --- | --- |
| เริ่มต้นใช้งาน | [ติดตั้ง](docs/getting-started/INSTALL.th.md) · [Quickstart](docs/operations/quickstart.th.md) · [ปฏิบัติการ](docs/operations/OPS.th.md) |
| สถาปัตยกรรม | [สถาปัตยกรรม](docs/architecture/ARCHITECTURE.th.md) · [Semantic memory และ White-box](docs/architecture/SEMANTIC_MEMORY_AND_WHITEBOX.th.md) |
| ความปลอดภัย | [Sandbox](docs/security/SANDBOX.th.md) · [การเข้าถึงเครือข่าย](docs/security/network-access.th.md) · [Turbo mode และ Dreamer](docs/operations/turbo-and-dreamer.th.md) |
| ทราฟฟิก | [ผูกหลักฐาน](docs/traffic/vulnerability-traffic-evidence.th.md) · [Surface และ Identity diff](docs/traffic/traffic-surface-and-identity-diff.th.md) · [HAR](docs/traffic/traffic-har.th.md) |
| การเชื่อมต่อ | [CI/CD และ SARIF](docs/integrations/ci-cd-sarif.th.md) · [Ghidra](docs/integrations/ghidra.th.md) · [Chat bridge](docs/integrations/chat-bridge.th.md) |
| Archive | [การจัดเก็บ Task archive](docs/operations/task-archive-storage.th.md) |

สารบัญทั้งหมดอยู่ที่ [docs/README.md](docs/README.md)

<details>
<summary>ผล Benchmark หน้า Report เทียบกับ ARTEX</summary>

Chromium เปิดรายการ Task เลือก Task ตัวอย่าง เปิด Report แล้วคัดลอก จากนั้นตรวจ SHA-256 ของ Clipboard เทียบกับ Markdown อ้างอิง ค่ามัธยฐานจากการสลับลำดับ 10 คู่บนเครื่องเดียว (Next.js dev server, ข้อมูลจำลอง, ปิด HTTP cache)

| ขั้นตอน (ms) | [APEX `31e17e5`](https://github.com/dek1billiontoken/apex/commit/31e17e549f9d9ff4d40decc4cee69a599ef11966) | [ARTEX `ad8d12f`](https://github.com/BaaRai/ARTEX/commit/ad8d12f8b18c9621a5ba92374dc6d07366f5af85) |
| --- | ---: | ---: |
| โหลดรายการ Task | 2,022.5 | 2,185.5 |
| เปิดรายละเอียด Task | 1,261 | 1,377 |
| เปิด Report | 377 | 392.5 |
| คัดลอกและอ่าน Clipboard | 122 | 124 |
| **ทั้งขั้นตอน** | **3,790** | **4,166** |

ทั้งสองแอปผ่าน 10/10 ทั้ง[รอบแรก](scripts/benchmark/report-ui/baseline.json)และ[รอบซ้ำ](scripts/benchmark/report-ui/repeat.json) ผลนี้วัดเฉพาะหน้า Report ไม่ได้สะท้อนประสิทธิภาพของ Backend, โมเดล หรือระบบจริง ทำซ้ำได้ด้วย [`compare.py`](scripts/benchmark/report-ui/compare.py) ([วิธีใช้](scripts/benchmark/README.th.md))

</details>

## สัญญาอนุญาต

APEX ใช้สัญญาอนุญาต [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`) ฐานความรู้ที่ฝังมาใช้เงื่อนไขของต้นทาง ดู [`knowledge/NOTICE`](knowledge/NOTICE) ประวัติโครงการ: [การพูดคุยเรื่องการพอร์ตครั้งแรก](https://github.com/dek1billiontoken/apex/pull/1)
