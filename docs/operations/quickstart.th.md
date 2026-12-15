# เริ่มต้นใช้งานด่วน 2 นาที (Local Quickstart)

คู่มือนี้สำหรับทดลอง APEX บนเครื่องของคุณเองด้วย Stack ครบชุด (PostgreSQL + Sandbox Runner + Panel + Recording Proxy) ผ่าน `scripts/quickstart.sh` และ `docker-compose.quickstart.yml`

> นี่คือ Stack สำหรับทดลองในเครื่อง (Local Lab) ไม่ใช่การตั้งค่าสำหรับ Production สำหรับการติดตั้งจริงดู [INSTALL.th.md](../getting-started/INSTALL.th.md) และ [OPS.th.md](OPS.th.md)

---

## 1. สิ่งที่ต้องมี

- Docker Engine หรือ Docker Desktop พร้อม Compose v2 (`docker compose`) หรือ `docker-compose` แบบเดิม
- `openssl` หรือ `/dev/urandom` สำหรับสร้าง Secret แบบสุ่ม
- พอร์ต `8787` (Web UI/API) และ `8788` (Recording Proxy) ว่างบนเครื่อง
- (ไม่บังคับ) [Ollama](https://ollama.com/) บน Host หากต้องการใช้ LLM ในเครื่องแบบไม่มีค่าใช้จ่าย
- (ไม่บังคับ) ขอบเขตเป้าหมายที่ได้รับอนุญาต (Authorization) สำหรับการสแกนเป้าหมายจริง

การ Build ครั้งแรกจะคอมไพล์ `apex`, `apex-runner`, `apex-worker` และ `apex-egress-proxy` จากซอร์ส จึงใช้เวลามากกว่าปกติ ครั้งถัดไปจะเร็วขึ้นมาก

---

## 2. เริ่มใช้งานใน 2 นาที

```bash
git clone https://github.com/dek1billiontoken/apex.git
cd apex
scripts/quickstart.sh
```

สคริปต์จะ:

1. สร้างไฟล์ `.env.quickstart` (สิทธิ์ `0600`) พร้อม Secret สุ่ม ได้แก่ `POSTGRES_PASSWORD`, `APEX_RUNNER_TOKEN`, `APEX_SECRET_KEY` และ `APEX_SETUP_TOKEN` โดยไม่แตะไฟล์ `.env` ของคุณและไม่เขียนทับไฟล์ `.env.quickstart` ที่มีอยู่
2. Build Image ทั้งหมด รวมถึง Image แบบ `build-only` (`apex-worker`, `apex-egress-proxy`)
3. เริ่ม Stack ด้วย `docker-compose.quickstart.yml` และรอจน `GET /api/health` ผ่าน (รอสูงสุด 3 นาที)
4. แสดง URL และขั้นตอนถัดไป

จากนั้น:

1. เปิด <http://127.0.0.1:8787>
2. กรอก One-time Setup Token ที่หน้า `/setup` โดยดูได้จาก:

   ```bash
   grep '^APEX_SETUP_TOKEN=' .env.quickstart
   ```

3. ตั้งรหัสผ่านผู้ใช้ `APEX` (ครั้งแรกครั้งเดียว)
4. ไปที่ **System → LLM** เพื่อเลือก Model/ผู้ให้บริการ แล้วเริ่มสร้าง Task แรกของคุณ

ตรวจสอบสถานะได้ด้วย:

```bash
curl -sS http://127.0.0.1:8787/api/health
docker compose --env-file .env.quickstart -f docker-compose.quickstart.yml ps
```

### คำสั่งของ `scripts/quickstart.sh`

| คำสั่ง | หน้าที่ |
| :--- | :--- |
| `scripts/quickstart.sh` หรือ `--up` | สร้าง `.env.quickstart` (ถ้ายังไม่มี), Build และเริ่ม Stack (ค่าเริ่มต้น) |
| `scripts/quickstart.sh --ollama` | ตั้งค่า LLM ให้ชี้ไปที่ Ollama บน Host (`host.docker.internal:11434`) แล้วเริ่ม Stack |
| `scripts/quickstart.sh --demo-target` | เริ่ม Demo Target สำหรับฝึกใน Sandbox Lab ภายใน (`demo-net`) ด้วย |
| `scripts/quickstart.sh --down` | หยุดและลบ Container/Network ของ Stack โดยยังเก็บ `.env.quickstart`, `data/`, `keys/` ไว้ |
| `scripts/quickstart.sh --help` | แสดงวิธีใช้ |

สามารถใช้ Flag ร่วมกันได้ เช่น:

```bash
scripts/quickstart.sh --ollama --demo-target
```

---

## 3. การใช้ Ollama (LLM ในเครื่อง)

1. ติดตั้งและเริ่ม Ollama บน Host:

   ```bash
   ollama serve
   ollama pull <model-name>   # เลือกโมเดลที่เหมาะกับเครื่องของคุณ
   ```

2. สร้าง/ตั้งค่า Stack ด้วย Flag `--ollama`:

   ```bash
   scripts/quickstart.sh --ollama
   ```

สคริปต์จะเพิ่ม/อัปเดตค่าต่อไปนี้ใน `.env.quickstart` แบบ Idempotent (ทุกครั้งจะแทนที่ค่าเดิมของสามตัวแปรนี้):

```dotenv
APEX_LLM_PROVIDER=ollama
APEX_LLM_BASE_URL=http://host.docker.internal:11434/v1
APEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434
```

`docker-compose.quickstart.yml` ตั้ง `extra_hosts: host.docker.internal:host-gateway` ให้ Container `apex` จึงเข้าถึง Ollama บน Host ได้ และ `APEX_LLM_PRIVATE_ENDPOINTS` เปิด Allowlist เฉพาะ `host.docker.internal:11434` ให้ผ่าน SSRF Guard ของ LLM Endpoint

หลังเริ่ม Stack ให้เลือก Model ที่มีอยู่ใน Ollama ที่หน้า **System → LLM** (หรือกำหนด `APEX_LLM_MODEL` ใน `.env.quickstart` ก่อนเริ่ม Stack) — สคริปต์ตั้งเพียง Provider/Base URL/Allowlist ไม่ได้เลือกชื่อ Model ให้โดยอัตโนมัติ

---

## 4. Demo Target (Sandbox Lab ภายในเครื่อง)

`--demo-target` จะเริ่ม Service `demo-target` (Profile `demo-target`) ซึ่งเป็น HTTP Server ตัวอย่างสำหรับฝึกใช้ APEX เท่านั้น **ไม่ใช่เป้าหมายจริง** รายละเอียด:

- สร้างจาก `deploy/docker/Dockerfile.demo-target` (Base Image แบบ Pin Digest, รันด้วย User ไม่ใช่ Root)
- ต่อเฉพาะเครือข่าย `demo-net` ที่เป็น `internal: true` (ไม่มีอินเทอร์เน็ตขาออก) และไม่เปิด Port บน Host
- เข้าถึงจาก Container `apex` ได้ที่ `http://demo-target:8080/`
- มีเส้นทางตัวอย่าง: `/`, `/health`, `/robots.txt`, `/admin`, `/api/v1/users` (ข้อมูลจำลอง) และ `POST /login` (ตอบกลับข้อความ Demo ไม่มีการตรวจรหัสผ่านจริง)

วิธีใช้:

```bash
scripts/quickstart.sh --demo-target
```

จากนั้นสร้าง Task ใน APEX โดยตั้ง Target Scope เป็น `http://demo-target:8080/` (ห้ามใช้ Stack นี้สแกนระบบจริงโดยไม่ได้รับอนุญาต)

> หากไม่ต้องการ Demo Target อย่าเพิ่ม `--demo-target` Service นี้จะไม่ถูกสร้าง/เริ่ม

---

## 5. การใช้ `docker-compose.quickstart.yml` โดยตรง

สคริปต์เป็นเพียง Wrapper ที่ช่วยสร้าง Secret, เลือก Profile และรอ Health Check หากต้องการควบคุมเอง:

```bash
# สร้าง/ตรวจสอบ .env.quickstart ก่อน (หรือรัน scripts/quickstart.sh --help)
docker compose --env-file .env.quickstart -f docker-compose.quickstart.yml \
  --profile build-only build
docker compose --env-file .env.quickstart -f docker-compose.quickstart.yml up -d
```

เมื่อใช้ Demo Target ให้เพิ่ม `--profile demo-target` ทั้งตอน Build และ Up หรือใช้ `--env-file` และ `-f` เดียวกันกับทุกคำสั่ง (`logs`, `ps`, `down`)

Services ใน Stack:

| Service | หน้าที่ |
| :--- | :--- |
| `postgres` | PostgreSQL 16 (Image Pin SHA-256 Digest) พร้อม Volume `pgdata` |
| `apex-runner` | Sandbox Runner สำหรับสร้าง Worker/Egress Proxy ต่อ Task (Mount Docker Socket) |
| `apex` | Web UI + API (`:8787`) + Recording Proxy (`:8788`) |
| `apex-worker`, `apex-egress-proxy` | Image ที่ Runner เรียกใช้ (Profile `build-only`; สคริปต์ Build ให้) |
| `demo-target` | Demo HTTP Server ภายในเครื่อง (Profile `demo-target`) |

ทุก Image ภายนอกถูก Pin ด้วย SHA-256 Digest ส่วน Image ของ APEX และ Demo Target ถูก Build จากซอร์สใน Repository ไม่มีการ Pull Image APEX จาก Registry

---

## 6. ข้อควรระวังด้านความปลอดภัย

- **Bind เฉพาะ Loopback:** `docker-compose.quickstart.yml` เปิด Port เป็น `127.0.0.1:8787` และ `127.0.0.1:8788` เท่านั้น (ใช้ `APEX_BIND_ADDR` ได้แต่ค่าเริ่มต้นคือ `127.0.0.1`) หากต้องการเข้าถึงจากเครื่องอื่น ให้ใช้ SSH Tunnel:

  ```bash
  ssh -L 8787:127.0.0.1:8787 user@your-host
  ```

  แล้วเปิด <http://localhost:8787> การตั้ง `APEX_BIND_ADDR=0.0.0.0` ควรทำเฉพาะอยู่หลัง Firewall/Reverse Proxy ที่ตรวจสอบแล้ว เพราะ Setup Token ป้องกันเฉพาะการตั้งค่าครั้งแรก ไม่ได้ป้องกันคอนโซลหลังตั้งค่าเสร็จ
- **สิทธิ์ของ `.env.quickstart`:** ไฟล์ถูกสร้างด้วย `umask 077` และ `chmod 600` เก็บ Secret ทั้งหมด (`POSTGRES_PASSWORD`, `APEX_RUNNER_TOKEN`, `APEX_SECRET_KEY`, `APEX_SETUP_TOKEN`) ห้าม Commit ไฟล์นี้ (มีใน `.gitignore`) ห้าม Copy หรือแชร์ และไม่ควรวางไว้ใน Directory ที่ Sync ขึ้น Cloud โดยไม่เข้ารหัส
- **Secret Key สำคัญมาก:** `APEX_SECRET_KEY` ใช้เข้ารหัสข้อมูลลับในฐานข้อมูล (API keys, Task credentials ฯลฯ) หากทำหายจะถอดรหัสข้อมูลเหล่านั้นไม่ได้ ควรสำรอง `.env.quickstart` (หรือ Key ที่ใช้) และ Volume/Data แยกต่างหาก
- **Docker Socket:** `apex-runner` ต้อง Mount `${APEX_DOCKER_SOCK:-/var/run/docker.sock}` เพื่อสร้าง Container Worker/Egress Proxy ต่อ Task ซึ่งเทียบเท่าสิทธิ์ระดับ Root บน Docker Host ให้รันเฉพาะบนเครื่องที่คุณควบคุมเอง
- **One-time Setup Token:** หลังตั้งรหัสผ่านผู้ใช้แล้ว Token นี้ไม่มีความหมายอีก แต่ก่อนหน้านั้นห้ามเปิดเผยให้ผู้อื่น
- **Demo Target:** เป็น Lab จำลองสำหรับฝึกเท่านั้น อย่านำไปใช้เป็น Target จริง และไม่ควรใช้ Quickstart Stack เป็น Production โดยไม่ปฏิบัติตามคู่มือ [OPS.th.md](OPS.th.md)
- **ขอบเขตการทดสอบ:** ใช้ APEX สแกนเฉพาะระบบที่คุณได้รับอนุญาตอย่างชัดเจนเท่านั้น

---

## 7. การหยุด การล้าง และการแก้ปัญหาเบื้องต้น

หยุด Stack (เก็บข้อมูลและ Secret ไว้):

```bash
scripts/quickstart.sh --down
```

เริ่มใหม่ภายหลังโดยไม่ต้องสร้าง Secret ใหม่:

```bash
scripts/quickstart.sh
```

หาก APEX ไม่ตอบสนอง:

1. ตรวจสอบ Container: `docker compose --env-file .env.quickstart -f docker-compose.quickstart.yml ps` — `postgres`, `apex-runner` และ `apex` ต้องมีสถานะ Healthy/Running
2. ตรวจ Log: `docker compose --env-file .env.quickstart -f docker-compose.quickstart.yml logs --tail=120 apex`
3. ตรวจ Health: `curl -sS http://127.0.0.1:8787/api/health`
4. ตรวจว่า Port `8787`/`8788` ไม่ถูกโปรแกรมอื่นใช้
5. บน Docker Desktop (Windows/macOS) ที่ Bind Mount มีปัญหา Self-test ให้ดู Overlay `docker-compose.desktop.yml` ใน [INSTALL.th.md](../getting-started/INSTALL.th.md#docker-desktop-บน-windows-และ-macos)

> การลบ Volume ฐานข้อมูล (เช่น `docker compose ... down -v`) จะลบข้อมูล Task/Findings/Memory ทั้งหมด ควรสำรองก่อนเสมอ
