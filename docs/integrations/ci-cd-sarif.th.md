# การเชื่อมต่อ CI/CD: SARIF Export, `apex scan` และ GitHub Code Scanning

APEX ส่งออกช่องโหว่ (Findings) ในรูปแบบ **SARIF 2.1.0** สำหรับ CI/CD Pipeline และหน้ารวมผลสแกนโค้ด โดยมีสองจุดเข้าใช้งาน:

| จุดเข้าใช้งาน | เหมาะเมื่อ | โค้ดที่เกี่ยวข้อง |
| :--- | :--- | :--- |
| `GET /api/exploration/findings/export?format=sarif` | มี Findings ใน APEX อยู่แล้วและต้องการดาวน์โหลดรายงานโดยตรง | `crates/apex-report/src/sarif.rs`, `crates/apex-server/src/handlers/exploration.rs` |
| `apex scan` CLI + GitHub Action | ต้องการสแกนแบบ Headless ตรวจ Threshold และอัปโหลด SARIF ใน Job เดียว | `crates/apex-cli/src/scan.rs`, `deploy/github-action/action.yml` |

[English](ci-cd-sarif.md)

---

## 1. การส่งออก SARIF 2.1.0 (`GET /api/exploration/findings/export?format=sarif`)

Endpoint นี้ต้องยืนยันตัวตน (`Perm::Authenticated`) ใช้ตัวกรอง Findings ชุดเดียวกับการแสดงรายการ/ส่งออก Findings และคืนไฟล์ SARIF ให้ดาวน์โหลด

```bash
curl -sS \
  -H "Authorization: Bearer $APEX_API_TOKEN" \
  "http://127.0.0.1:8787/api/exploration/findings/export?scope=all&format=sarif" \
  -o findings.sarif
```

### Query Parameters

| พารามิเตอร์ | ความหมาย |
| :--- | :--- |
| `format` | ต้องเป็น `sarif` สำหรับผลลัพธ์ SARIF (รูปแบบอื่นที่รองรับ: `json`, `csv`, `md-single`, `md-zip`) หากไม่ระบุหรือไม่รู้จักจะตอบ HTTP 400 `bad format` |
| `scope` | `all` ส่งออกทุก Finding; `filtered` (หรือไม่ระบุ/ค่าว่าง) ใช้ตัวกรองด้านล่าง; `selected` ส่งออกเฉพาะ `ids` ที่คั่นด้วยจุลภาค |
| `ids` | รายการ Finding ID ที่เป็นจำนวนเต็มบวก คั่นด้วยจุลภาค จำเป็นเมื่อใช้ `scope=selected` |
| `task_id` | จำกัดเฉพาะ Findings ของ Task เดียว |
| `severity`, `status`, `report_state`, `verification_status`, `vulnclass`/`vuln_class` | ตัวกรอง Findings ค่า `all` หมายถึงไม่กรอง |
| `q`, `sort`, `asset_scope`, `company` | ตัวกรองค้นหา/เรียงลำดับและตัวกรอง Asset/Company ที่ใช้ร่วมกับหน้ารายการ Findings |

Response Headers:

- `Content-Type: application/sarif+json; charset=utf-8`
- `Content-Disposition: attachment; filename="findings-<YYYYMMDD-HHMMSS>.sarif"` (เวลาท้องถิ่นของเซิร์ฟเวอร์)

### โครงสร้างเอกสาร SARIF

- `$schema`: `https://json.schemastore.org/sarif-2.1.0.json`
- `version`: `2.1.0`
- `runs[0].tool.driver`: ชื่อ `APEX`, เวอร์ชันจาก Crate ที่ Build, `informationUri` และรายการ `rules` ที่ตัดรายการซ้ำแล้ว
- `runs[0].invocations[0]`: `executionSuccessful: true` และ `endTimeUtc`
- `runs[0].results`: หนึ่ง Result ต่อหนึ่ง Finding เรียงตามความรุนแรง (critical ก่อน) แล้วตามเวลาสร้าง (ใหม่ก่อน) แล้วตาม Finding ID
- เอาต์พุตเป็น JSON แบบมี indent และปิดท้ายด้วย newline

### การแปลงระดับความรุนแรง (Severity Mapping)

ความรุนแรงของ Finding ถูกแปลงใน `crates/apex-report/src/sarif.rs` ดังนี้:

| Severity ของ APEX | `level` ใน SARIF | `security-severity` (คะแนนแบบ CVSS) | ลำดับการเรียง |
| :--- | :--- | :--- | :--- |
| `critical` | `error` | `9.5` | 0 |
| `high` | `error` | `8.0` | 1 |
| `medium` | `warning` | `5.5` | 2 |
| `low` | `note` | `3.0` | 3 |
| อื่นๆ / informational | `note` | `1.0` | 4 |

ทุก Result มี `properties.severity` ซึ่งเก็บค่าดั้งเดิมจาก APEX ด้วย ผู้บริโภคผลลัพธ์จึงไม่ต้องเดาจาก `level` เท่านั้น

### Rules, Tags, Locations และ Fingerprints

- **Rule ID:** สร้างจาก `vuln_class` (ถ้าว่างใช้ `name` แล้วจึงใช้ `uncategorized`) โดยแปลงเป็นตัวพิมพ์เล็กคั่นด้วยขีดกลาง Finding ที่มี Rule ID เดียวกันจะใช้ Rule เดียวกัน และระดับความรุนแรงสูงสุดในกลุ่มจะกำหนด `defaultConfiguration.level` และ `security-severity` ของ Rule
- **Tags:** รหัส `CWE-*`, `CAPEC-*` และ `WSTG-*` ที่พบใน class, name, summary, evidence, report และ task description จะถูกดึงออก แปลงเป็นตัวพิมพ์ใหญ่ ตัดซ้ำ เรียงลำดับ และใส่ใน `rules[].properties.tags`
- **Locations:** รูปแบบ `file:line[:column]` ในข้อความ Finding จะถูกแปลงเป็น `artifactLocation.uri` พร้อม `region` (`startLine` และ `startColumn` หากมี) Path ที่มี `..` และบรรทัด `0` จะถูกปฏิเสธ หากไม่พบตำแหน่งไฟล์ จะใช้ URL ของ Traffic ที่ผูกกับ Finding หรือ URI แบบ `http(s)`/`ws(s)`/`file` แรกในข้อความ Finding; กรณีสุดท้ายใช้ `findings/finding-<id>.md` (หรือ `findings/<rule-id>` เมื่อไม่มี ID)
- **Fingerprints:** `partialFingerprints.primaryLocationLineHash` คือ SHA-256 แบบกำหนดแน่นอนจาก Rule ID, Finding ID, class, name, location, summary และ evidence โดย **ไม่ขึ้นกับเวลาที่ส่งออก** การสแกนซ้ำจึงจับคู่ Finding เดิมกับ Alert เดิมใน GitHub Code Scanning ได้
- **Result Properties:** `finding_id`, `status`, `report_state`, `severity`, `security-severity`, `task_description`, `created_at`, `poe_level`, `verification_status`, `verification_note`, `confidence_rationale`, `counterevidence`, `traffic_count`, `evidence_version`, `report_evidence_version`

---

## 2. คำสั่ง `apex scan`

`apex scan` (`crates/apex-cli/src/scan.rs` เรียกจาก `crates/apex-cli/src/main.rs`) ทำงานแบบ Headless กับ APEX Server ที่กำลังรันอยู่:

1. สร้าง Task ผ่าน `POST /api/tasks` (description, goal, timeout และ `turbo` หากระบุ)
2. Poll `GET /api/tasks/{id}` ทุก `--poll-interval` วินาทีจนกว่า Task จะสิ้นสุด
3. ส่งออก Findings จาก `GET /api/exploration/findings/export?task_id=<id>&format=<format>`
4. เขียนรายงานไปยัง `--output` (หรือ stdout) แล้วประเมิน `--fail-on` และคืน Exit Code สำหรับ CI

### Flags

| Flag | ค่าเริ่มต้น | ความหมาย |
| :--- | :--- | :--- |
| `--server <url>` | `http://127.0.0.1:8787` (env `APEX_SERVER_URL`) | Base URL ของ APEX Server (รองรับเฉพาะ `http`/`https`; ปฏิเสธ query string และ fragment) |
| `--token <jwt>` | env `APEX_API_TOKEN` | Bearer JWT สำหรับ APEX API แนะนำให้ใช้ Environment Variable เพื่อไม่ให้ Token ปรากฏใน Process Arguments; Token จะถูกปิดบังใน Log และ Error |
| `--target <url-or-host>` | — | Target URL, Domain, IP หรือ Host จำเป็นเว้นแต่ระบุ `--repo` |
| `--repo <path>` | — | Path ของ Repository/Codebase สำหรับแนวทาง White-Box `codeaudit` จำเป็นเว้นแต่ระบุ `--target` |
| `--goal <text>` | Goal มาตรฐานในตัว | วัตถุประสงค์การประเมินแบบกำหนดเอง |
| `--format <fmt>` | `sarif` | `sarif`, `json`, `md` หรือ `csv` (`md` จะเรียก API เป็น `md-single`) |
| `--output <path>` | stdout | เขียนรายงานไปยังไฟล์ (สร้าง Directory ต้นทางให้อัตโนมัติ) |
| `--fail-on <severity>` | `high` | เกณฑ์ที่ทำให้คืน Exit Code `2`: `critical`, `high`, `medium`, `low` หรือ `none` |
| `--timeout <seconds>` | `1800` | เวลารอสูงสุดสำหรับ Task สแกน |
| `--poll-interval <seconds>` | `5` | ระยะเวลา Poll สถานะ Task |
| `--turbo` | ปิด | เปิด Turbo mode ของ Task สำหรับ CI แบบไม่มีคนเฝ้า (อนุมัติ `ask` อัตโนมัติพร้อม Audit; Scope, Target gate, กฎ Deny และ Operator block ยังคงมีผล) |
| `-h`, `--help` | — | แสดงวิธีใช้และคืน Exit Code `0` |

รองรับทั้ง `--flag value` และ `--flag=value` โดย Flag ใน Command Line จะมีผลเหนือ `APEX_SERVER_URL`/`APEX_API_TOKEN` และต้องระบุ `--target` หรือ `--repo` อย่างน้อยหนึ่งอย่าง

### ตัวอย่าง

```bash
apex scan \
  --server https://apex.example.com \
  --token "$APEX_API_TOKEN" \
  --target https://app.example.com \
  --repo . \
  --goal "Assess authentication and API authorization" \
  --format sarif \
  --output out/apex-results.sarif \
  --fail-on high
```

ความคืบหน้า การเปลี่ยนสถานะ Task สรุปจำนวน Findings และ Error จะเขียนไปที่ stderr ส่วนรายงานที่ส่งออกจะไปที่ stdout เว้นแต่กำหนด `--output`

### Exit Codes

| Code | ความหมาย |
| :--- | :--- |
| `0` | สแกนเสร็จและไม่มี Finding ใดถึงหรือเกินเกณฑ์ `--fail-on` (รวมถึงการเรียก `--help`) |
| `1` | ข้อผิดพลาดด้าน Argument/การใช้งาน, เครือข่าย/การยืนยันตัวตนล้มเหลว, Task ล้มเหลว/ถูกยกเลิก/ถูก Pause/Timeout ที่เซิร์ฟเวอร์, ส่งออกล้มเหลว หรือ CLI รอเกิน `--timeout` |
| `2` | สแกนเสร็จและมี Finding อย่างน้อยหนึ่งรายการถึงหรือเกินเกณฑ์ `--fail-on` |

การประเมิน Threshold ใช้ลำดับความรุนแรง (`critical > high > medium > low > info`) เมื่อใช้ `--fail-on none` จะไม่มีทางคืน Exit Code `2` แต่ยังส่งออกรายงานตามปกติ สำหรับรูปแบบที่ไม่ใช่ SARIF ตัว CLI จะดึง JSON Export เพื่อนับ Severity เมื่อจำเป็น และหากเซิร์ฟเวอร์ยังไม่รองรับ `format=sarif` (HTTP 400 `bad format`) CLI จะถอยไปดึง JSON แล้วแปลงเป็น SARIF 2.1.0 ให้ในเครื่อง

---

## 3. GitHub Action และ GitHub Code Scanning

Composite Action อยู่ที่ `deploy/github-action/action.yml` พร้อม Workflow ตัวอย่างที่ `deploy/github-action/examples/apex-security-scan.yml` และคู่มือการใช้งานที่ `deploy/github-action/README.md`

### การตั้งค่า

1. **ติดตั้งไบนารี `apex` บน Runner** ให้อยู่ใน `PATH` (หรือกำหนด `apex-binary` ชี้ไปที่ไบนารี)
2. **ตั้งค่า Server URL** เป็น Repository หรือ Organisation Variable:

   ```bash
   gh variable set APEX_SERVER_URL --body "https://apex.example.com"
   ```

3. **ตั้งค่า API Token** เป็น Repository หรือ Organisation Secret:

   ```bash
   gh secret set APEX_API_TOKEN
   ```

4. **เพิ่ม Action** ใน Repository: คัดลอก `deploy/github-action` ไปที่ `.github/actions/apex-scan` แล้วอ้างอิง `./.github/actions/apex-scan` หรืออ้างอิง `./deploy/github-action` หากมี Path นี้ใน Checkout
5. **เพิ่ม Workflow** ตาม `examples/apex-security-scan.yml` ไว้ที่ `.github/workflows/apex-security-scan.yml` และกำหนด `target` ที่ได้รับอนุญาต

สิทธิ์ขั้นต่ำของ Workflow:

```yaml
permissions:
  contents: read
  security-events: write
```

### Inputs และ Outputs

| Input | จำเป็น | ค่าเริ่มต้น | หมายเหตุ |
| :--- | :--- | :--- | :--- |
| `server-url` | ใช่ | — | ส่งเป็น `--server` |
| `api-token` | ใช่ | — | ส่งผ่าน Environment `APEX_API_TOKEN` เท่านั้น ไม่ผ่าน Command Line |
| `target` | ใช่ | — | ขอบเขตที่ได้รับอนุญาต (`--target`) |
| `repo-path` | ไม่ | `.` | Path ของ Repository (`--repo`) |
| `goal` | ไม่ | `''` | `--goal` แบบเลือกได้; หากว่างจะไม่ส่ง Flag |
| `format` | ไม่ | `sarif` | `--format` |
| `output-file` | ไม่ | `apex-results.sarif` | Path ของ `--output` |
| `fail-on` | ไม่ | `high` | เกณฑ์ `--fail-on` |
| `timeout` | ไม่ | `1800` | `--timeout` (วินาที) |
| `poll-interval` | ไม่ | `''` | `--poll-interval`; หากว่างจะไม่ส่ง Flag |
| `turbo` | ไม่ | `true` | `true` เปิด `--turbo`; `false` ปิด |
| `upload-sarif` | ไม่ | `true` | อัปโหลดรายงานไป GitHub Code Scanning |
| `apex-binary` | ไม่ | `apex` | Path หรือชื่อไบนารี CLI |

| Output | ค่า |
| :--- | :--- |
| `report-file` | Path ของรายงาน SARIF ที่สร้าง |
| `exit-code` | Exit Code ของ `apex scan` (`0`, `1` หรือ `2`) |

### ลำดับการทำงานเมื่อเกิดข้อผิดพลาดและการอัปโหลด

- Step สแกนจับ Exit Code ของ CLI แล้วคืน `0` เพื่อให้ Step ถัดไปทำงานต่อได้
- เมื่อ `upload-sarif` เป็น `true` และมีไฟล์รายงาน Action จะอัปโหลดด้วย `github/codeql-action/upload-sarif@v3` โดยใช้ `category: apex-scan` ซึ่งเกิดแม้ `apex scan` คืน Exit Code `2` (พบช่องโหว่เกินเกณฑ์) Alert จึงปรากฏใน GitHub Code Scanning ก่อนที่ Job จะล้มเหลว
- Step สุดท้ายจะส่งต่อ Exit Code เดิม ทำให้ Job ล้มเหลวเมื่อได้ `2` (เกินเกณฑ์) หรือ `1` (สแกนผิดพลาด)
- หากไม่พบไฟล์รายงาน จะข้ามการอัปโหลดพร้อม Warning
- Input ทั้งหมดถูกส่งให้ Shell ผ่าน `env:` และใส่เครื่องหมายคำพูด بنابراین Token จะไม่ปรากฏใน `argv`, `ps` หรือ Command Log

### ข้อควรระวังด้านความปลอดภัย

- **Pull Request จาก Fork:** Repository Secret และ Variable จะไม่ถูกส่งให้ Workflow ที่มาจาก Fork ห้ามเปิดเผย `APEX_API_TOKEN` ให้โค้ดที่ไม่น่าเชื่อถือ และหลีกเลี่ยงการ Checkout โค้ด PR ที่ไม่น่าเชื่อถือขณะมี Secret
- **ขอบเขตการอนุญาต:** `target` ต้องอยู่ในขอบเขตที่ได้รับอนุญาตสำหรับ Repository/Branch ที่รันสแกน
- **Turbo mode:** Action ตั้ง `turbo` เป็น `true` โดยค่าเริ่มต้นสำหรับการรันแบบไม่มีคนเฝ้า ทุกการอนุมัติ `ask` จะถูกบันทึก (`decided_by='turbo'`) แต่กฎ Deny, Target gate, Scope และ Operator block ยังคงมีผล หากต้องการให้สแกนหยุดเมื่อมีคำขออนุมัติ ให้ตั้ง `turbo: 'false'`
- **การควบคุมการอัปโหลด:** ตั้ง `upload-sarif: 'false'` เมื่อต้องการเพียงไฟล์รายงานแล้วนำ Output `report-file` ไปใช้ใน Step ถัดไป
