# การปฏิบัติการและการดูแลระบบ (`OPS`)

## 1. การเริ่มต้นระบบ (Startup)

Docker (แนะนำ):

```bash
cp .env.example .env          # ตั้งค่า POSTGRES_PASSWORD และ APEX_RUNNER_TOKEN; และ LLM key ถ้ามี
docker compose build apex apex-runner
docker compose --profile build-only build apex-worker apex-egress-proxy
docker compose up -d
docker compose logs apex | grep "Setup token"
```

จำเป็นต้องรัน `--profile build-only` ด้วย เพราะ `apex-worker` และ `apex-egress-proxy` เป็นบริการที่ Runner สร้างขึ้นใหม่สำหรับแต่ละ Task

เปิด `http://localhost:8787` หน้า `/setup` จะถามหา One-time Setup Token ที่พิมพ์ไว้ใน Log ตอนเริ่มระบบ

จากซอร์สโค้ด (ไม่ฝัง UI):

```bash
cargo run --bin apex -- -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788   # เฉพาะ Backend
cd web && npm run dev                    # UI ที่ :5173, /api proxy ไปที่ Backend
# หรือ: ./dev.sh                         # ทั้งคู่ พร้อม Traffic proxy ที่ :8788
```

Process จะพิมพ์บรรทัด `[config] snapshot {...}` หนึ่งบรรทัดตอนเริ่มทำงาน ซึ่งเป็นบันทึกที่เชื่อถือได้ของการตั้งค่าที่มีผลจริง โดยไม่มีการพิมพ์รหัสผ่านหรือ Token ลงใน Log (DSN จะถูกผ่าน `apex_config::redact`)

## 2. ลำดับความสำคัญของการตั้งค่า (Configuration Precedence)

| การตั้งค่า | ลำดับการอ่านค่า | โค้ด |
| :--- | :--- | :--- |
| Config file | `APEX_CONFIG` → `./config.json` → `config.json` ข้างไบนารี | `apex_config::load` |
| PostgreSQL DSN | `APEX_PG_DSN` → `APEX_PG_HOST`/`PORT`/`USER`/`PASSWORD`/`DBNAME`/`SSLMODE` → `database.dsn` → ประกอบจากฟิลด์ย่อย | `apex_config::postgres_dsn` |
| Skill directory | `APEX_SKILL_DIR` → `skill_dir` → `<binary dir>/skills` | `apex_config::skill_dir` |
| JWT / secret key directory | `APEX_JWT_KEY_DIR` → `<binary dir>` (ไม่อยู่ใน Data dir ที่เปิดอ่านได้) | `apex_config::key_dir` |
| Secret encryption key | `APEX_SECRET_KEY` → `<key dir>/secret.key` → สร้างไฟล์ Key ใหม่ | `apex_db::DB::init_secrets` |
| Noise profile | `APEX_NOISE_PROFILE` (`off` ค่าเริ่มต้น; `quiet`, `balanced`, `aggressive`) หรือตั้งใน UI | `apex_egress::egress::profile_from_env` |
| Untrusted-output boundary | เปิดเป็นค่าเริ่มต้น; `APEX_UNTRUSTED_BOUNDARY=0\|false\|off\|no` เพื่อปิด | `crates/apex-agent/src/untrusted_boundary.rs` |
| Trusted proxies (login rate limit) | `APEX_TRUSTED_PROXIES` (IP/CIDR คั่นด้วยจุลภาค; ว่าง = ไม่เชื่อถือ Proxy ใด) | `crates/apex-server/src/login_limit.rs` `parse_trusted_proxies` |
| Target user agent | `APEX_TARGET_USER_AGENT` (ใช้เมื่อ Noise profile ไม่ใช่ `off`) | `apex_egress::egress::profile_by_name` |
| Budgets | `APEX_TASK_BUDGET_TOKENS` / `_TURNS`, `APEX_INTENT_BUDGET_TOKENS` / `_TURNS` | `crates/apex-agent/src/budget.rs` |
| LLM & proxy private endpoints | `APEX_LLM_PRIVATE_ENDPOINTS` (`host` หรือ `host:port` คั่นด้วยจุลภาค) อนุญาตให้ `base_url`/`proxy` ของ LLM profile และ `proxy_pool_check` ชี้ไป IP ภายใน (loopback, RFC 1918, CGNAT, link-local, ULA) ได้ ถ้าไม่ระบุจะถูกปฏิเสธ ยกเว้น Ollama `localhost:11434` สำหรับ `base_url` เท่านั้น | `handlers/llm.rs`, `proxy_pool.rs` |
| ADB endpoints (worker) | `APEX_ADB_ENDPOINTS` (`host:port` คั่นด้วยจุลภาค) ยกเว้น ADB bridge ที่ระบุจาก Target gate สำหรับ Worker เท่านั้น ไม่รับ CIDR, ค่าที่ไม่มีพอร์ต, link-local หรือ metadata | `apex-intercept` `parse_adb_endpoints` |
| Worker memory | `APEX_WORKER_MEMORY_MIB` (ค่าเริ่มต้น `2048`) ขีดจำกัดหน่วยความจำของคอนเทนเนอร์ Worker บน Docker backend | `apex-runner` |
| Traffic retention | Setting `traffic_retention_days` (`0`–`3650`, `0` = เก็บตลอด) ลบ Exchange ที่เก่ากว่ากำหนดพร้อม Body/FTS/Stream | `handlers/settings.rs` |

โปรไฟล์ Agent, Providers, การแจ้งเตือน และค่า Runtime อื่นๆ เก็บอยู่ในฐานข้อมูลและแก้ไขได้ที่ **System → LLM / Settings / Notify**

## 3. การสำรองและกู้คืนข้อมูล (Backup & Restore)

```bash
scripts/backup.sh                       # Dump เฉพาะฐานข้อมูล เก็บ 14 รอบ
scripts/backup.sh --with-data --keep 30 # สำรอง data/ ด้วย เก็บ 30 รอบ
```

การกู้คืนลงในฐานข้อมูลที่ว่างเปล่า:

```bash
gunzip -c backups/apex-db-<ts>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

**ต้องสำรอง Key directory แยกต่างหากด้วยเสมอ:** หากไม่มี `jwt.key` และ `secret.key` จะไม่สามารถยืนยัน JWT หรือถอดรหัสความลับที่เก็บในฐานข้อมูลได้

Schema migrations เป็นแบบเดินหน้าอย่างเดียว (`crates/apex-db/migrations/`) ไม่มี Down migrations หากต้องการย้อนเวอร์ชันให้ Dump ฐานข้อมูลก่อนอัปเกรด แล้วกู้คืนกลับลงฐานข้อมูลว่างก่อนเริ่มไบนารีรุ่นเดิม

## 4. การหมุนเวียนกุญแจ (Key Rotation)

- **`jwt.key`:** ใช้เซ็น Session token แบบ HS256 อายุ 7 วัน การเปลี่ยนไฟล์นี้จะทำให้ Session ทั้งหมดหมดอายุและผู้ใช้ทุกคนต้องล็อกอินใหม่
- **`secret.key` (หรือ `APEX_SECRET_KEY`):** กุญแจ AES-256-GCM สำหรับ API keys, MCP env, Task credentials และ Captured auth headers

เมื่อสงสัยว่ากุญแจอาจรั่วไหล ให้รัน `scripts/rotate-secrets.sh`:

```bash
# ใช้งานกับ PostgreSQL (เข้ารหัสแถว enc:v1:* ใหม่ทั้งหมดและเพิ่ม auth.password_version แบบ Atomic):
APEX_PG_DSN="$APEX_PG_DSN" scripts/rotate-secrets.sh --key-dir ./keys

# ภายใน Docker Compose:
docker compose exec apex /app/scripts/rotate-secrets.sh --key-dir /app/keys --dsn "$APEX_PG_DSN" --apex-bin /app/apex
docker compose restart apex
```

สคริปต์จะปรับสิทธิ์ Key dir เป็น `0700`, สร้างไฟล์ Key ใหม่แบบ `0600`, เข้ารหัสข้อมูลลับทั้งหมดใน PostgreSQL ใหม่ภายใน Transaction เดียว **ก่อน** ย้าย `secret.key` เข้าที่แบบ Atomic, และรีสตาร์ตเพื่อยกเลิก JWT Sessions ทั้งหมด

## 5. การวินิจฉัยและการตรวจสอบในเครื่อง

- `GET /api/health` — สถานะระบบ เวอร์ชัน และสุขภาพ Provider
- `GET /api/logs`, `GET /api/logs/stream` — Log sink แบบ Live (ดูใน **System → Logs**)
- `scripts/verify.sh` — รัน CI checks ในเครื่อง (`--full` เพิ่ม workspace tests ครบชุดและ Web static build, `--security` รัน `cargo audit`)
- `cargo check --workspace --tests` และ `cargo test -p apex-server --lib` — ตรวจสอบการคอมไพล์ทั้ง Workspace และ Unit/Contract tests ของฝั่ง Server รวมถึงการเชื่อม Tool ของ Live agents (`crates/apex-server/src/agent_tools.rs`, `crates/apex-server/src/agent_tools_extra.rs`)
- `cargo test --workspace` — รันการทดสอบทั้งหมด (ตั้งค่า `APEX_TEST_DATABASE_URL` เพื่อให้เทสต์ที่ต้องใช้ PostgreSQL ทำงานด้วย)
- `node scripts/verify-roadmap.mjs --mode repo` — ตรวจความสอดคล้องของ Migration, Docker digest pinning, GitHub Action และ Path ในเอกสาร
- **การทดสอบ Live E2E ภายใต้ Sandbox:** ใช้ Task แบบไม่มีเป้าหมาย (Targetless) เพื่อตรวจว่า Planner/Worker เรียก Tool จริงได้ครบโดยไม่มี Unknown tools ส่วนการทดสอบ HTTP/Banner จริงต้องใช้เป้าหมายที่ได้รับอนุญาตซึ่งอยู่นอกเครือข่าย Docker (`egress-net` และช่วง CIDR ภายในถูกบล็อกโดย `APEX_NEVER_CIDRS` ตามออกแบบ) ดูรายละเอียดใน [SANDBOX.th.md](../security/SANDBOX.th.md)
