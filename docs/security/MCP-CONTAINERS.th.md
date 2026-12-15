# Stdio MCP แยกตาม Task ในคอนเทนเนอร์ (Docker)

เมื่อเปิดใช้งาน `APEX_SANDBOX=required` บริการ stdio MCP จะรันในคอนเทนเนอร์เฉพาะแยกตาม Task และชื่อ MCP โดยการตั้งค่าฝั่งผู้ดูแลระบบของ Runner จะเป็นผู้กำหนด Image, Command, Arguments, Environment และ Memory limit ทั้งนี้ Task หรือ LLM ไม่สามารถส่ง Image, Command, Mount หรือตัวเลือก Docker ผ่าน MCP API ได้ ส่วน HTTP/SSE MCP ยังคงใช้ Remote transport ตามปกติ และ Runtime เสริมนี้ยังไม่รองรับ Kubernetes

## ตัวอย่างการตั้งค่า REA (Optional)

Build Image บน Docker engine ที่ Runner ใช้งาน:

```sh
docker build -f deploy/docker/Dockerfile.mcp-rea --target rea -t apex-mcp-rea:local .
```

คำสั่งนี้ติดตั้ง REA 6.8.0 (Node, JDK 21, JADX MCP JAR ที่ตรวจ Checksum แล้ว) สำหรับวิเคราะห์ APK/JADX แบบ Static (ไม่รวม Android emulator หรือ Ghidra) จากนั้นสร้างไฟล์ `mcp-profiles.json` สำหรับผู้ดูแลระบบนอก Workspace ของ Task (คัดลอกจาก [deploy/mcp-profiles.example.json](../../deploy/mcp-profiles.example.json) ได้):

```json
{
  "rea": {
    "image": "apex-mcp-rea:local",
    "command": "/usr/local/bin/rea-task",
    "args": ["mcp"],
    "env": {
      "REA_JADX_HEAP_MIB": "2048"
    },
    "memory_mib": 4096
  }
}
```

ใน `docker-compose.yml` มีตัวอย่างบรรทัด Mount ไฟล์นี้แบบ Read-only เข้า `apex-runner` และตัวแปร `APEX_MCP_PROFILES_FILE=/etc/apex/mcp-profiles.json` อยู่ในคอมเมนต์ของ service `apex-runner` — สร้างไฟล์ `mcp-profiles.json` แล้วเปิดใช้บรรทัดเหล่านั้น จากนั้นสร้าง Runner ใหม่เพื่อโหลดโปรไฟล์ และลงทะเบียน Server ชื่อ **rea** ในหน้าจัดการ MCP ของ UI (ค่า `command/args/env` ในฐานข้อมูลจะไม่ถูกใช้ในโหมด Sandbox เพราะ Runner profile มีอำนาจตัดสินสูงสุด)

MCP container เห็น Task workspace เดียวกันที่ `/workspace` เช่นเดียวกับ Worker ดังนั้นเครื่องมือใน MCP server ต้องรับ container path (เช่น `/workspace/...`) ไม่ใช่ host path (ดู [skills/rea/SKILL.md](../../skills/rea/SKILL.md))

### ขอบเขต Native Binary (Ghidra) และแนวทางที่แนะนำ

ภาพ `apex-mcp-rea` ไม่ได้ติดตั้ง Ghidra ไว้ภายใน และเครื่องมือ `open_binary` ของ `rea` จะคืน `capability_unavailable` เมื่อเปิดไฟล์ Native binary (ELF, PE, Mach-O) ในโหมด Sandbox ทั้งนี้เป็นข้อจำกัดเชิงสถาปัตยกรรมที่ตั้งใจไว้จากผลตรวจสอบ `rea-agents@6.8.0`:

- **ไม่รองรับ Ghidra HTTP Sidecar:** `GhidraProvider` ของ `rea-agents@6.8.0` รองรับเฉพาะการติดตั้ง Official Ghidra `12.1.x` (verified `12.1.4`) แบบ Local ผ่าน `GHIDRA_INSTALL_DIR` + JDK 21 (`JAVA_HOME`) เพื่อรัน `analyzeHeadless` แบบ Synchronous ผ่าน Unix domain socket (`ReaGhidraBridge.java`) ไม่สามารถเชื่อมต่อไปยัง `biniamfd/ghidra-headless-rest` (`APEX_GHIDRA_URL`) ของ APEX ได้
- **ข้อจำกัดของ Sandbox Container:** ใน `crates/apex-sandbox/src/docker_mcp.rs` และ `crates/apex-server/src/mcp_sandbox.rs` มีข้อจำกัดที่ไม่เหมาะกับการรัน Ghidra headless แบบ Synchronous ในคอนเทนเนอร์เดียวกัน:
  - `timeout_seconds` ค่าเริ่มต้นของ Task MCP คือ `120` วินาที (เทียบกับ `REA_GHIDRA_STARTUP_TIMEOUT_MS` ค่าเริ่มต้น `330000` ms ของ REA) หากการวิเคราะห์เกินเวลาที่ตั้งไว้ `apex-mcp-bridge` จะรีเซ็ตและทำลายคอนเทนเนอร์ `rea` ทั้งหมด
  - `Dockerfile.mcp-rea` ตั้ง `TMPDIR=/workspace/.rea-tmp` ซึ่ง `GhidraSessionRoot` ของ REA ปฏิเสธโฟลเดอร์ที่ขึ้นต้นด้วย `.` (เพื่อเลี่ยงข้อจำกัดชื่อโปรเจกต์ของ Ghidra) แล้วถอยกลับไปใช้ `/tmp` ที่ถูกจำกัดเป็น `128m` tmpfs สำหรับเก็บ Target snapshot และโปรเจกต์ชั่วคราว
  - โปรไฟล์ `4096 MiB` (ปิด Swap) ต้องแชร์หน่วยความจำระหว่าง Node, JADX (`REA_JADX_HEAP_MIB=2048`) และ Ghidra (`GHIDRA_HEADLESS_MAXMEM=2G` ค่าเริ่มต้น + native `decompile` workers) อีกทั้งไฟล์ Official Ghidra `12.1.4` เพิ่มขนาด Image กว่า 1.2 GiB

**แนวทางที่แนะนำ:**

1. **โหมด Sandbox (`APEX_SANDBOX=required` — แนะนำ):** ใช้ `apex-mcp-rea` สำหรับ APK/JADX, JavaScript/Electron, .NET และ Static metadata (เช่น `inspect_artifact`) ส่วนการ Decompile/วิเคราะห์ Native binaries ให้เปิดใช้ Ghidra sidecar ของ APEX (`docker-compose.ghidra.yml`, `APEX_GHIDRA_URL`) ร่วมกับเครื่องมือในตัว `ghidra_*` ที่รันแบบ Asynchronous (ดู [docs/integrations/ghidra.th.md](../integrations/ghidra.th.md))
2. **กรณีจำเป็นต้องใช้ `open_binary` ของ REA กับ Ghidra:** ให้รัน `rea` นอก Sandbox container (เช่น ใช้ Remote HTTP/SSE MCP ในโหมด `APEX_SANDBOX=required` หรือใช้โหมด `APEX_SANDBOX=off` สำหรับ stdio MCP) โดยติดตั้ง Ghidra `12.1.x` (`12.1.4`) และ JDK 21+ 64-bit, ตั้งค่า `GHIDRA_INSTALL_DIR` และ `JAVA_HOME`, มี `ps` จาก `procps` ใน `PATH`, ใช้ `TMPDIR` ที่ไม่มีชื่อโฟลเดอร์ขึ้นต้นด้วย `.`, ตั้ง `timeout_seconds` ของ MCP server ให้สูงกว่า `330` วินาที, ตรวจความพร้อมด้วย `rea doctor` และส่ง Host path ตามคู่มือใน [skills/rea/SKILL.md](../../skills/rea/SKILL.md)

## โครงสร้าง Image อื่นๆ และขอบเขตความปลอดภัย

Image ของ Stdio MCP ที่สร้างเองจาก Target `runtime` ใน `deploy/docker/Dockerfile.mcp-rea` ต้องมี `/usr/local/bin/apex-mcp-bridge` และ `/usr/local/bin/apex-exec-wrap`, รองรับ UID/GID `10001`, Rootfs แบบ Read-only และไม่ประกาศ `VOLUME` เพิ่มเติม:

- **Shared Workspace:** ทั้ง Bash และ MCP เห็นโฟลเดอร์ Task เดียวกันที่ `/workspace` แต่ไม่เห็น Task อื่น, `keys/` หรือ Docker socket
- **การส่งผ่านค่า:** `apex-mcp-bridge` ใช้ Base64-encoded arguments ผ่าน Unix socket `/tmp/apex-mcp.sock` (ไม่ใช่การเข้ารหัส) และระบบปฏิเสธตัวแปร Environment ที่ดูเหมือน Credential (`*_KEY`, `*_TOKEN`, `*_PASSWORD`, `*_SECRET`)
- **Network & Resources:** คอนเทนเนอร์ MCP เชื่อมต่อเฉพาะเครือข่ายภายในของ Task ผ่าน Egress Proxy จำกัด 2 CPU / 256 PIDs และปิด Swap

## เซสชัน ความล้มเหลว และการทดสอบ

การเรียกใช้งานต่อ Task/ชื่อจะถูกเรียงคิว (Serialized) และใช้ Stdio session เดิมซ้ำ หาก Transport ล้มเหลว, Timeout หรือตอบกลับเกินขนาด ระบบจะรีเซ็ตเฉพาะคอนเทนเนอร์ MCP นั้น (โดยไม่กระทบ Bash หรือไฟล์ใน `/workspace`) และไม่ Replay คำขออัตโนมัติ

การทดสอบ Isolation (Opt-in ต้องใช้ Docker บน Linux):

```sh
docker build -f deploy/docker/Dockerfile.mcp-rea --target runtime -t apex-mcp-runtime:test .
docker build -f deploy/docker/Dockerfile.worker -t apex-worker:local .
docker build -f deploy/docker/Dockerfile.egress-proxy -t apex-egress-proxy:local .
APEX_TEST_DOCKER_MCP=1 cargo test -p apex-sandbox --test docker_mcp_isolation -- --nocapture
```

หากไม่ได้ตั้งค่า `APEX_TEST_DOCKER_MCP=1` หรือไม่สามารถเชื่อมต่อ Docker ได้ การทดสอบ `test_docker_mcp_isolation` จะข้ามตัวเองโดยอัตโนมัติ สามารถระบุ Image ที่มีอยู่แล้วผ่าน `APEX_MCP_TEST_IMAGE`, `APEX_WORKER_IMAGE` และ `APEX_EGRESS_PROXY_IMAGE` (รวมถึง `DOCKER_SOCK` / `DOCKER_HOST`) ส่วน Helper test ที่ไม่ต้องใช้ Docker ยังคงรันได้ตามปกติด้วย `cargo test -p apex-sandbox --test sandbox_tests test_docker_demux_and_mcp_helpers`.
