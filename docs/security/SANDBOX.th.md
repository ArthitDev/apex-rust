# สถาปัตยกรรม Container Sandbox (`SANDBOX`)

Sandbox overlay แยกส่วน **Panel** ที่มีสิทธิ์สูง (`apex` ซึ่งถือ PostgreSQL credentials, `jwt.key`, `secret.key`, `config.json` และ LLM keys) ออกจากคอนเทนเนอร์ **Worker** แบบใช้แล้วทิ้งประจำแต่ละ Task (`apex-worker:local`)

## คอมโพเนนต์หลัก

1. **`apex` (Panel):** ให้บริการ API, UI และ DB-only tools (`report_finding`, `insert_assets`, `record_fact`) ไม่ Mount `/var/run/docker.sock` และไม่รันคำสั่ง Agent บนเครื่อง Panel เมื่อ `APEX_SANDBOX=required` (ค่าเริ่มต้น)
2. **`apex-runner` (`:8789` บนเครือข่ายภายใน `runner-net`):** เป็นบริการ **เดียว** ที่ Mount Engine socket (ค่าฝั่งโฮสต์จาก `APEX_DOCKER_SOCK` ค่าเริ่มต้น `/var/run/docker.sock`) ต้องยืนยันตัวตนด้วย `Authorization: Bearer $APEX_RUNNER_TOKEN` ในทุก Endpoint รวมถึง `GET /v1/health` ทำหน้าที่สร้างและติดตาม Worker + Egress Proxy ประจำ Task ด้วย Docker label (`apex.task=<id>`)
3. **`apex-worker-<id>` (`apex-worker:local`):** รันด้วย UID/GID `10001:10001`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--pids-limit 512`, `--memory 2g`, `--cpus 2`, มี `tmpfs` แบบจำกัดขนาดที่ `/tmp` และ `/home/exec`, Mount **เฉพาะ** `/app/data/tasks/<id>:/workspace:rw` และเชื่อมต่อ **เฉพาะ** เครือข่ายภายใน `apex-task-<id>` (`internal: true`)
4. **`apex-egress-<id>` (`apex-egress-proxy:local`):** เชื่อมต่อระหว่าง `apex-task-<id>` กับ `egress-net` บังคับใช้ Domain suffix และ CIDR allowlists (ปฏิเสธเป็นค่าเริ่มต้น และบล็อก RFC1918, Loopback, Link-local, Cloud metadata `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`, `fd20:ce::254`, Gateway/Subnet ของเครือข่าย Docker และ NAT64 ผ่าน `APEX_NEVER_CIDRS`) ทั้งบน HTTP/HTTPS CONNECT (`:3128`) และ SOCKS5 (`:1080`) พร้อม DNS Pinning และบันทึก JSONL audit log ลง `/app/data/egress-audit/<id>/egress.jsonl`

## การเปิดใช้งาน Sandbox (`APEX_SANDBOX=required` เป็นค่าเริ่มต้น)

ตั้งแต่รุ่นนี้เป็นต้นไป `APEX_SANDBOX` มีค่าเริ่มต้นเป็น **`required`** หาก `runner` ไม่พร้อมใช้งาน ระบบจะปฏิเสธการเริ่ม Task ใหม่และ Pause Task ที่กำลังรันอยู่โดยไม่มี Fallback ไปรันบน Panel หากต้องการปิดชั่วคราวสำหรับการพัฒนาในเครื่อง ให้ตั้ง `APEX_SANDBOX=off` (ระบบจะแสดงแบนเนอร์เตือนและบันทึก `sandbox=off` ลงใน Event log ของทุก Task)

### เครื่องมือในโหมด `required` และ `apex-nmap`

Worker image มี Bash, curl, DNS utilities, Git, jq, Nmap และ Python โดยคำสั่ง `nmap` บน PATH ของ Worker (`/usr/local/bin/nmap`) คือตัวชิม `apex-nmap` (`crates/apex-nmap`) ที่ทำ TCP connect scan ผ่าน SOCKS5 (`ALL_PROXY`) ของ Task Egress Proxy เนื่องจาก Worker ไม่มี Default route และ stock `/usr/bin/nmap` ไม่สนใจ `ALL_PROXY`:
- พอร์ตจะรายงานว่า `open` เฉพาะเมื่อ Proxy เชื่อมต่อสำเร็จเท่านั้น พอร์ตอื่นทั้งหมดจะรายงานว่า `inconclusive` (เพราะ Proxy ปฏิเสธทั้งพอร์ตที่ปิด ถูกกรอง และอยู่นอก Scope เหมือนกัน)
- รองรับ `-sT -Pn -n -6 -p -oN -oX --open --reason -v -d -T --max-rate --max-retries --unprivileged` จำกัดสูงสุด 1,024 connections ต่อรอบ, 16 in-flight, 10 วินาทีต่อการเชื่อมต่อ และ 5 นาทีต่อรอบ ปฏิเสธโหมด Raw packet (`-sS`, `-sU`, `-O`, `-A`, `-sV`, `-sC`, `--script`)

### การ Retest ช่องโหว่ในโหมด Sandbox
การ Retest จะได้รับ Worker, Egress Proxy และ Workspace แยกต่างหากที่ `tasks/retest-<conversation-id>` โดยสืบทอดเฉพาะ Egress scope ที่ Operator อนุมัติจาก Task ต้นทาง

## การปรับสิทธิ์ตอนเริ่มต้น (Startup Permission Migration)

เมื่อเซิร์ฟเวอร์รันด้วย Root และเปิด Privilege dropping การเริ่มระบบครั้งแรกจะซ่อมแซมสิทธิ์ของ Workspace และบันทึกไว้ที่ `<data>/.exec-permissions-v1` (สิทธิ์ `0700` ของ Root) เพื่อให้การรีสตาร์ตครั้งถัดไปตรวจสอบ Metadata โดยไม่ต้องไล่เปิดไฟล์ซ้ำทั้งหมด หากมีการกู้คืนไฟล์จากภายนอก ให้ลบไฟล์ Cache นี้ขณะระบบหยุดทำงานเพื่อให้ระบบซ่อมสิทธิ์ใหม่ทั้งหมดในรอบถัดไป

## บันทึกการเสริมความมั่นคงปลอดภัย (Security Hardening Notes)

- **การล้าง Worker หลัง Execution error:** หากคำสั่ง Timeout, ถูกยกเลิก หรือ Stream ขาด Runner จะลบคอนเทนเนอร์ Worker ทิ้งทันที (เพื่อกำจัด Background/Detached processes ทั้งหมด) แล้วสร้างใหม่ในการรันครั้งถัดไป โดยข้อมูลใน `/workspace` ยังคงอยู่
- **Tamper-proof egress audit log:** Worker ไม่สามารถอ่าน แก้ไข หรือปลอมแปลงไฟล์ `/app/data/egress-audit/<id>/egress.jsonl` ได้ เพราะถูก Mount เฉพาะในคอนเทนเนอร์ Proxy เท่านั้น
- **Kernel-backed kill-switch:** Worker รัน `apex-exec-wrap --init` เป็น PID 1 และเมื่อสั่ง `POST /v1/tasks/{id}/kill` Runner จะรัน `apex-exec-wrap --kill-uid 10001` สแกน `/proc` โดยตรง (เอาชนะ `setsid`, `nohup`, double-fork และ `trap '' TERM`) และบังคับลบคอนเทนเนอร์หากยังมี Process ค้างอยู่
- **No scope drift (`approved_by_operator`):** เฉพาะแถว `task_scope` ที่ Operator อนุมัติ (`approved_by_operator = true`) และ `task_intercept_rules` เท่านั้นที่ให้สิทธิ์ Sandbox Egress แก่ Bash, `WebFetch` และ Shared browser ส่วนรายการที่ Agent เพิ่ม (`add_task_scope`) หรือ Auto-added (`insert_assets`) มีไว้สำหรับวัด Coverage เท่านั้น (`approved_by_operator = false`)
- **Target-Gate Approval vs. Worker Egress:** การอนุมัติผ่าน Target-Gate เป็นการปลดล็อกเฉพาะระดับ Tool call เท่านั้น หากต้องการให้ Worker ออกเน็ตไปยังเป้าหมายได้ต้องอนุมัติใน Task Scope (`POST /api/tasks/{id}/scope`) ด้วย โดยสามารถตรวจสอบนโยบายและ Log ล่าสุดของ Proxy ได้ที่ `GET /api/tasks/{id}/egress`
- **Prompt-injection blast radius (CVE-2026-151911 / ARTEX ≤ 0.7.0):** APEX ไม่รัน Agent command บน Panel เมื่อ `APEX_SANDBOX=required` (ค่าเริ่มต้น; ค่า `APEX_SANDBOX` ที่ว่างหรือไม่ได้ตั้งจะถูกตีความเป็น `required` และค่าที่ไม่รู้จักจะทำให้เริ่มระบบไม่ผ่าน) Worker แต่ละ Task แยก container/workspace/egress และไม่มีสิทธิ์อ่าน transcript ของ Task อื่น
  - **Transcript/private data:** `FileTranscripts::save` สร้างโฟลเดอร์ `transcripts` ด้วยสิทธิ์ `0700` และไฟล์ด้วย `0600` บน Unix ทุกครั้งที่บันทึก และตอนเริ่มระบบ `lock_down_private_data_dirs` (`crates/apex-server/src/datadir_private.rs`) จะย่อสิทธิ์โฟลเดอร์ `transcripts`/`noa` และไฟล์ภายในให้ owner-only ผ่าน `openat`/`O_NOFOLLOW` โดยปฏิเสธ symlink และ hardlink (ถ้าพบจะทำให้ startup isolation check ล้มเหลวแบบ fail-closed)
  - **Persistent platform tools:** `create_custom_tool`, `update_custom_tool`, `create_mcp`, `update_mcp`, `create_skill`, `update_skill_file` ที่ `auto` role ใช้ได้จะถูกตรวจผ่าน intercept rules (`intercept_persistence_rules_v1` seed เป็น `ask`) ใน `GovernanceRuntimeHook` ก่อนเรียกใช้เครื่องมือ; หากไม่มี rule ที่ match, interceptor ใช้งานไม่ได้, operator ไม่อนุมัติ หรือหมดเวลา ระบบจะปฏิเสธและบันทึก audit (`guard.persistence.*`) เสมอ การอนุมัติ/ปฏิเสธทำได้ผ่าน pending intercept ของ Interceptor ตามปกติ

## ข้อจำกัดการทดสอบ Target บนเครือข่าย Docker ในเครื่อง (Local Docker Egress Limitation)

ภายใต้โหมด Docker Sandbox ฟังก์ชัน `proxy_never_list` (`crates/apex-sandbox/src/docker.rs`) ร่วมกับ `NEVER_CIDRS` (`crates/apex-sandbox/src/never.rs`) จะส่งค่า `APEX_NEVER_CIDRS` ไปยัง `crates/apex-egress-proxy/src/main.rs` โดยรวม Subnet ของ `egress-net`, `apex-task-<id>`, Gateway ของ Docker bridge, RFC 1918, Loopback, Link-local, Cloud metadata และ NAT64 ไว้ทั้งหมด:

- **ผลกระทบต่อ Target Container ในเครื่อง:** คอนเทนเนอร์เป้าหมายที่ต่อเข้ากับเครือข่าย Docker `egress-net` (หรืออยู่ใน Subnet ของ Docker bridge / Private range) **จะยังคงถูก Egress Proxy ปฏิเสธโดยออกแบบ** แม้จะเพิ่มโฮสต์หรือ IP นั้นลงใน Task Scope (`approved_by_operator = true`) แล้วก็ตาม
- **แนวทางทดสอบ E2E ที่ปลอดภัย:**
  - **ทดสอบการเชื่อม Tool และ Loop ของ Planner/Worker:** ใช้ Task แบบไม่มีเป้าหมาย (Targetless task) เพื่อตรวจสอบการจ่ายงาน, การเรียก Server-backed tools และการบังคับใช้ Guard โดยไม่มี Unknown tools
  - **ทดสอบการตอบสนอง HTTP/Banner จริง:** ใช้เป้าหมายที่ได้รับอนุญาตซึ่งอยู่นอกเครือข่าย Docker และไม่อยู่ในรายการ CIDR ต้องห้าม โดยอนุมัติไว้ใน Task Scope อย่างชัดเจน
  - **ห้ามลดความเข้มงวดของนโยบาย:** อย่าแก้ไขหรือลดทอน `APEX_NEVER_CIDRS` หรือ Policy ของ Egress Proxy เพียงเพื่อทดสอบ Demo ในเครื่อง
