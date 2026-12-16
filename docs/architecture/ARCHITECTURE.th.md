# สถาปัตยกรรม APEX (คู่มือระดับโค้ด)

ส่วน [Architecture](https://github.com/dek1billiontoken/apex#architecture) ใน README แสดงแผนภาพคอมโพเนนต์และภาพรวมระดับสูง เอกสารนี้บันทึกแผนผังระดับโค้ด การไหลของการทำงาน และขอบเขตความน่าเชื่อถือ (Trust boundaries) ที่อาจมองข้ามได้ง่ายเมื่ออ่านแต่ละแพ็กเกจแยกกัน

## 1. กราฟทั้งสอง (The two graphs)

ระบบเก็บกราฟที่เชื่อมโยงกันสองชุดไว้ใน PostgreSQL (`crates/apex-db/schema.sql`):

| กราฟ | ตอบคำถามว่า | ตารางหลัก | โค้ด |
| :--- | :--- | :--- | :--- |
| **Asset graph** | *มีอะไรอยู่บ้าง?* | `companies`, `company_scope`, `assets`, `task_scope` | `crates/apex-db/src/assets.rs`, `companies.rs`, `company_scope.rs`, `task_assets.rs` |
| **Exploration graph** | *ลองทำอะไรไปแล้ว ได้ผลอย่างไร และทำไม?* | `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` | `crates/apex-db/src/exploration.rs`, `coverage_ledger.rs`, `finding_assets.rs` |

Anchors ผูก Finding เข้ากับ Assets ที่ใช้พิสูจน์ (`crates/apex-db/src/finding_assets.rs`) ส่วน Snapshot ของทราฟฟิกถูกจัดเก็บแยกและอ้างอิงจาก Findings (`crates/apex-db/src/finding_traffic.rs`, `finding_traffic_archive.rs`, `crates/apex-traffic/src/archive.rs`)

`DB` จะรัน `crates/apex-db/schema.sql` แบบ idempotent ทุกครั้งที่เริ่มทำงาน จากนั้นจึงรัน Migration แบบมีเลขลำดับจาก `crates/apex-db/migrations/*.sql` โดยบันทึกชื่อและ SHA-256 ลงใน `schema_migrations` ทั้งนี้ Migration ที่เผยแพร่แล้วจะไม่ถูกแก้ไขย้อนหลัง แต่จะแก้ไปข้างหน้าด้วยไฟล์ใหม่เสมอ

## 2. แผนผังแพ็กเกจ (Package map)

| แพ็กเกจ / Crate | ความรับผิดชอบ | หมายเหตุ |
| :--- | :--- | :--- |
| `crates/apex-cli` (bin `apex`) | จุดเริ่มต้นของ Process | Flags (`-addr`, `-data`, `-proxy`), คำสั่ง `apex scan` (`crates/apex-cli/src/scan.rs`), Startup config snapshot, Signal handling, Graceful drain |
| `crates/apex-config` | อ่านไฟล์ Config + Env | `path`, `load`, `postgres_dsn`, `skill_dir`, `key_dir`, `redact` (Env ชนะไฟล์) |
| `crates/apex-db` | Persistence ทั้งหมด | `DB`, Stores ที่เป็นอิสระจาก Manager; คอลัมน์ลับเข้ารหัส AES-256-GCM ใน `crates/apex-db/src/secrets.rs` |
| `crates/apex-agent` | บทบาท LLM และเครื่องมือ | `goals`, `planner`, `worker`, `mainagent`, `retester`; `ToolSet` ใน `tools.rs`; `toolcatalog.rs` |
| `server` (`apex-server`) | HTTP API + Orchestration + Live Tools | Router (~270 routes), `Manager`, `Engine`, JWT auth, SSE broadcaster, live tool wiring (`crates/apex-server/src/agent_tools.rs`, `crates/apex-server/src/agent_tools_extra.rs`, `crates/apex-server/src/agent_builtin_tools.rs`, `crates/apex-server/src/tool_registry.rs`) |
| `traffic` (`apex-traffic`) | Recording proxy | MITM proxy, Replay, Rewrite rules, Body archive (SQLite FTS5) |
| `evidence` (`apex-evidence`) | คลังหลักฐาน | Snapshot Request/Response ที่ผูกกับ Findings |
| `intercept` (`apex-intercept`) | ประตูอนุมัติ (Approval gate) | Judge, Argv grammar, Target gate, Pins, Risk scoring (`PreToolUse` hook) |
| `guard` (`apex-guard`) | การเชื่อม Hook | ผูกการตัดสินใจของ `intercept` เข้ากับ Hook registry; `NewTargetOnly` สำหรับ Planner/MainAgent |
| `egress` (`apex-egress`) | ตัวคุมความดัง (Noise governor) | Token bucket ต่อโฮสต์, Jitter, Concurrency caps, Backoff 429/503 (ค่าเริ่มต้นเป็น Passthrough) |
| `llmpool` / `llmrec` | Provider pool / Recorder | การหมุนเวียน (Rotation), Health, Usage + การบันทึก Wire ดิบ |
| `mcphttp` (`apex-mcphttp`) | MCP client | HTTP/SSE transport สำหรับ Remote MCP servers |
| `notify` (`apex-notify`) | การแจ้งเตือนขาออก | Email, Webhook, Telegram, Slack, Feishu, DingTalk, WeCom พร้อม Masking และ SSRF guards |
| `report` (`apex-report`) | สร้างรายงาน | ส่งออก Findings เป็น Markdown, CSV, JSON และ SARIF 2.1.0 (`crates/apex-report/src/sarif.rs`) |
| `sidequestion` | ระบบถามแทรก `/btw` | ถาม Operator ระหว่างรันหรือถามแทรกจาก Context Snapshot |
| `skills/` | นิยามสกิล | หนึ่ง `SKILL.md` ต่อหนึ่งโฟลเดอร์ย่อย โหลดจาก `SkillDir()` |

Frontend อยู่ใน `web/` (Next.js 16, React 19) และ build เป็น static export ที่ `webui/` (เสิร์ฟผ่าน `APEX_WEBUI_DIR`)

## 3. การทำงานแบบ End-to-End: Goal → Finding พร้อมหลักฐาน

1. **การสร้าง Task:** handler สร้าง Task (`crates/apex-server/src/handlers/tasks.rs`) บันทึก Task, ขอบเขต และเป้าหมายตั้งต้น พร้อมสร้าง Exploration graph (`crates/apex-db/src/tasks.rs`)
2. **การเริ่ม Loop:** `Engine` (`crates/apex-server/src/engine.rs`) เริ่ม Planner loop และ Worker tasks จำนวน $N$ ตัวภายใต้ Context ของ Task
3. **การแตกเป้าหมาย:** บทบาท `goals` เขียน Goals และ Operation constraints ผ่าน `set_goals` / `set_constraints`
4. **การวางแผน:** Planner (`crates/apex-agent/src/planner.rs`) อ่านสถานะ คิวรี Asset graph ตัดสิน Goal และสร้าง Intents (`addOneIntent`) โดยทุก Intent เป็นโหนดใน Exploration graph
5. **การปฏิบัติการ:** Worker (`crates/apex-agent/src/worker.rs`) จอง Intent รันเครื่องมือผ่าน Guard hooks และเขียน Facts กลับเข้ากราฟ
6. **เครื่องมือและทราฟฟิก:** Shell และ HTTP/WebFetch วิ่งผ่าน Recording proxy และ Egress governor โดย HTTP client ของแพลตฟอร์มใช้ Target gate / pinned dial (`crates/apex-intercept/src/target_dial.rs`) และตรวจ Redirect ซ้ำเมื่อมีการ Redirect หรือตอน Dial จริง (หากวิ่งผ่าน Proxy จะตรวจ Pin ด้วยชื่อเท่านั้นเพราะ Proxy เป็นผู้เปิด Socket เอง)
7. **Findings:** `addFinding` บันทึก Severity, Class, Confidence และ Asset references; `crates/apex-db/src/findings.rs` ทำ Deduplication และผูกหลักฐานจากทราฟฟิก (`crates/apex-traffic/src/evidence.rs`, `crates/apex-db/src/finding_traffic.rs`)
8. **การปิดงาน:** `prove_goal` ทำเครื่องหมายว่า Goal บรรลุแล้ว เมื่อครบทุก Goal Task จะปิดตัวลง (`goal_met` ถูกปิดไว้โดยค่าเริ่มต้นเพื่อป้องกันการข้ามการพิสูจน์)

### 3.1 การเชื่อม Tool ฝั่งเซิร์ฟเวอร์สำหรับ Live Agents

ขณะรันจริง (`crates/apex-server/src/runtime_live.rs`) ฟังก์ชัน `role_tools` (`crates/apex-server/src/agent_tools.rs`) และ `ToolRegistry::resolve` (`crates/apex-server/src/tool_registry.rs`) จะประกอบและกรองชุด Tool ต่อบทบาท (`planner`, `worker`, `mainagent` รวมถึง `conversation_role_tools` สำหรับการสนทนาเดี่ยว) โดยใช้ Schema และ Description จาก Catalog เดียวกันกับ DB seeds — แหล่งข้อมูลหลักอยู่ที่ `crates/apex-server/src/agent_tools.rs`, `crates/apex-server/src/agent_tools_extra.rs`, `crates/apex-server/src/agent_builtin_tools.rs` และ `crates/apex-server/src/tool_registry.rs`:

| หมวดหมู่เครื่องมือ | ตัวอย่าง Tool หลัก | บทบาทที่เชื่อม |
| :--- | :--- | :--- |
| **Graph & Goals** | `graph_overview`, `list_findings`, `list_facts`, `node_detail`, `list_goals`, `add_intent`, `prove_goal`, `goal_met`, `record_fact`, `report_finding` | `planner`, `worker`, `mainagent` (แยกสิทธิ์อ่าน/เขียนตามบทบาท) |
| **Assets, Scope & Network** | `list_assets`, `list_companies`, `add_company_scope`, `add_task_scope`, `list_untested_assets`, `insert_assets`, `network_access` | `planner`, `worker`, `mainagent` |
| **Coordination, Leases, Creds & Coverage** | `task_brief`, `lease_status`, `wait_for_lease`, `get_intent_context`, `record_coverage`, `save_task_credential`, `list_task_credentials`, `ask_operator` | `planner` (leases), `worker` |
| **Traces, Digests & Knowledge** | `knowledge_lookup`, `expand_digest`, `get_worker_output`, `get_worker_trace`, `search_all_worker_traces`, `list_worker_traces` | `planner`, `worker`, `mainagent` |
| **Planner & Mainagent Controls** | `upsert_hypothesis`, `record_capability`, `report_planning_wait`, `list_planning_continuations`, `kill_work`, `steer_work`, `add_hint`, `set_goals`, `set_constraints` | `planner`, `mainagent` |
| **Ingest & Ghidra Sidecar** | `ingest_bbot`, `ingest_scan_output`, `ghidra_status`, `ghidra_analyze`, `ghidra_job`, `ghidra_functions`, `ghidra_decompile`, `ghidra_strings`, `ghidra_attack_surface` | `worker` |
| **Semantic Memory & White-box** | `ingest_source_routes`, `correlate_code_traffic`, `recall_similar_memory` | `planner`, `worker` |
| **Sandbox, Workspace Files & Web** | `Bash` (ผ่าน Sandbox), `Read`, `Write`, `Edit`, `Glob`, `Grep`, `WebFetch`, `web_search` | `planner` (Read/Glob/Grep + Web), `worker` (ทั้งหมด) |
| **Registry / Skills / Traffic / MCP** | `Skill`, `list_skills`, `bind_finding_traffic`, `get_finding_traffic`, `traffic_surface`, `diff_identity`, custom tools, `mcp__*` | ตามการผูกสิทธิ์ใน `ToolRegistry::resolve` |

Tool ที่คืนข้อมูลจากภายนอก/เป้าหมาย (เช่น `list_assets`, `task_brief`, `get_worker_trace`, `knowledge_lookup`, `ingest_*`, `ghidra_*`) ถูกกันไว้นอก `trusted_tool_names()` เพื่อให้อยู่ภายใต้ Untrusted-output boundary ตามปกติ และตรวจสัญญาการเชื่อม Tool ได้ด้วย `cargo test -p apex-server --lib`

## 4. การควบคุมการทำงาน (Execution Control)

- **Per-task context:** การ Pause/Cancel/Kill แนบสาเหตุผ่าน cancel cause (`crates/apex-agent/src/cancelcause.rs`) เพื่อให้ Activity trace บันทึกได้ว่าใครเป็นผู้สั่งหยุด
- **Per-intent control:** UI สามารถ Pause/Cancel เฉพาะ Intent ได้; `steerBox` เข้าคิวคำสั่งปรับทิศทางจาก Planner ที่ Worker `PreToolUse` hook จะอ่านก่อนเรียกเครื่องมือถัดไป
- **Delete barrier:** `Engine.BeginDelete` ติดตั้ง Barrier แบบ Atomic เพื่อปฏิเสธการเขียนใหม่หลังเริ่มลบ และรอให้ Writer ที่ค้างอยู่ทำงานเสร็จ
- **Quiet mode:** เมื่อ Open-goal fingerprint ไม่เปลี่ยน ระบบจะระงับรอบ Planner ที่ซ้ำซ้อนระหว่างที่ยังมีงานค้าง

## 5. ขอบเขตความน่าเชื่อถือ (Trust Boundaries)

| ขอบเขต | การอิมพลีเมนต์ |
| :--- | :--- |
| **Tool output → model** | Nonce-tagged markers รอบผลลัพธ์เครื่องมือ (เปิดเป็นค่าเริ่มต้น; ปิดด้วย `APEX_UNTRUSTED_BOUNDARY=0`) ดู `crates/apex-agent/src/untrusted_boundary.rs` |
| **Command → host** | กฎ Allow จับคู่ Simple command ของ Bash ที่มี Prefix ตรงตามลำดับเท่านั้น (Pipeline, Redirection, Wrapper เช่น `env`, `sudo`, `xargs`, `find -exec`, `sh -c` จะไม่ได้รับ Allow ต่อ) ส่วน Deny และ Ask ตรวจลึกเข้าไปใน Wrapper และ Pipeline ด้วย |
| **URL → network** | Target gate + `PinnedDialer` + `RedirectCheck`: ตรวจ Scope กับ DNS ที่ Resolve ใหม่ ณ เวลา Dial |
| **Secrets → disk/log** | `crates/apex-db/src/secrets.rs` เข้ารหัสคอลัมน์ลับด้วย AES-256-GCM แยก Nonce ต่อค่า และ AAD `table.column`; `jwt.key` อยู่ใน `apex_config::key_dir` เท่านั้น และ Log พิมพ์เฉพาะ `apex_config::redact(dsn)` |
| **Approval → audit** | ทุกการตัดสินใจบันทึกผู้ทำ (`jwtSubject`), แหล่งที่มา และคำตัดสิน ตรวจสอบได้ที่ `/api/intercept/history` |

## 6. การตัดสินใจเชิงสถาปัตยกรรม (ADRs)

- **ADR-001 — Nonce-tagged untrusted output:** ครอบผลลัพธ์เครื่องมือด้วย Nonce ประจำรอบ แทนการไว้ใจให้โมเดลแยกแยะคำสั่งกับข้อมูลเอง
- **ADR-002 — Pin at dial time:** การตรวจ URL อย่างเดียวไม่พอเพราะ DNS อาจเปลี่ยนระหว่าง Hook กับการเชื่อมต่อจริง จึงต้อง Resolve ใหม่และเชื่อมต่อเฉพาะ IP ที่เทียบแล้ว
- **ADR-003 — AES-GCM with per-column AAD:** ผูก Ciphertext เข้ากับชื่อตารางและคอลัมน์ เพื่อไม่ให้ย้ายค่าเข้ารหัสข้ามฟิลด์ได้

## 7. ความสามารถเพิ่มเติม (SARIF/CI-CD, Semantic Memory, White-Box Correlation, Quickstart)

| ความสามารถ | ส่วนประกอบหลัก |
| :--- | :--- |
| **SARIF 2.1.0 และ CI/CD** | `crates/apex-report/src/sarif.rs` สร้าง SARIF ผ่าน `GET /api/exploration/findings/export?format=sarif` และปุ่มส่งออกบนแดชบอร์ด; `crates/apex-cli/src/scan.rs` (`apex scan`) และ `deploy/github-action/action.yml` รัน APEX ใน Pipeline ดู [`docs/integrations/ci-cd-sarif.md`](../integrations/ci-cd-sarif.md) และ [`docs/integrations/ci-cd-sarif.th.md`](../integrations/ci-cd-sarif.th.md) |
| **Semantic Memory ข้าม Task** | ตาราง `semantic_memory` ใน `crates/apex-db/migrations/0033_semantic_memory.sql`, โค้ด `crates/apex-db/src/semantic_memory.rs` และ `crates/apex-agent/src/semantic_memory.rs`; API `/api/memory/search`, `/api/memory/index-task/{id}`, `/api/memory/stats`, `/api/memory/{id}` (`crates/apex-server/src/handlers/memory.rs`) และแผง Semantic Memory บนแดชบอร์ด |
| **White-Box ↔ Live Traffic Correlation** | Provenance ของ Asset ใน `crates/apex-db/migrations/0034_asset_source_provenance.sql`; `crates/apex-db/src/source_surface.rs`, `crates/apex-agent/src/source_surface.rs`, `crates/apex-server/src/handlers/source_surface.rs` (`/api/tasks/{id}/source-routes`, `/api/tasks/{id}/source-surface-diff`); แผง Source-Surface Diff บนแดชบอร์ด และ `skills/codeaudit/SKILL.md` ที่อัปเกรดแล้ว ดู [`docs/architecture/SEMANTIC_MEMORY_AND_WHITEBOX.th.md`](SEMANTIC_MEMORY_AND_WHITEBOX.th.md) |
| **All-in-One Quickstart** | `docker-compose.quickstart.yml` และ `scripts/quickstart.sh` ดู [`docs/operations/quickstart.th.md`](../operations/quickstart.th.md) |
