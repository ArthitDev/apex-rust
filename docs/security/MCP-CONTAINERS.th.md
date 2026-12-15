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
