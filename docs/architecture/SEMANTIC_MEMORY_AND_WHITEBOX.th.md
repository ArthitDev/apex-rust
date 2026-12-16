# ความจำเชิงความหมายข้าม Task และการเทียบ White-Box ↔ Live Surface

เอกสารนี้อธิบายความสามารถใหม่สองส่วนที่ทำงานคู่กับ Exploration graph:

1. **Cross-Task Semantic Memory** — เก็บ Lessons, Findings, Dreamer batches และ Techniques ข้าม Task พร้อม Embedding และการค้นหาแบบ Hybrid (Vector + Lexical)
2. **White-Box ↔ Live Surface Correlation** — ดึง Route จากซอร์สโค้ดแบบ Static แล้วเทียบกับ Live Traffic ที่บันทึกไว้ เพื่อหา `matched`, `code_only` และ `traffic_only`

| ส่วน | ไฟล์หลัก |
| :--- | :--- |
| Schema ความจำเชิงความหมาย | `crates/apex-db/migrations/0033_semantic_memory.sql`, `crates/apex-db/src/migrate.rs` |
| Store + Hybrid scoring | `crates/apex-db/src/semantic_memory.rs` |
| Embedder และ Recall tool | `crates/apex-agent/src/semantic_memory.rs` |
| REST API `/api/memory/*` | `crates/apex-server/src/handlers/memory.rs` |
| Provenance ของ Source Route | `crates/apex-db/migrations/0034_asset_source_provenance.sql`, `crates/apex-db/src/source_surface.rs` |
| Static extractor + Correlation tools | `crates/apex-agent/src/source_surface.rs` |
| REST API `/api/tasks/{id}/source-*` | `crates/apex-server/src/handlers/source_surface.rs` |

[สถาปัตยกรรม APEX](ARCHITECTURE.th.md) · [Quickstart](../operations/quickstart.th.md)

---

## 1. Cross-Task Semantic Memory (ความจำเชิงความหมายข้าม Task)

### 1.1 Storage: Migration `0033_semantic_memory.sql`

Migration `crates/apex-db/migrations/0033_semantic_memory.sql` ถูกขึ้นทะเบียนใน `crates/apex-db/src/migrate.rs` และสร้างตาราง `semantic_memory_entries`:

| คอลัมน์ | ชนิด | หมายเหตุ |
| :--- | :--- | :--- |
| `id` | `BIGSERIAL PRIMARY KEY` | รหัส Entry |
| `source_task_id` | `TEXT NOT NULL DEFAULT ''` | Task ต้นทาง (สตริง) |
| `entry_kind` | `TEXT NOT NULL` | `lesson`, `finding`, `dreamer_batch`, `technique` (มี CHECK constraint) |
| `title`, `content` | `TEXT NOT NULL` | ต้องไม่ว่างหลัง Trim |
| `tags`, `tech_stack` | `TEXT[] NOT NULL DEFAULT '{}'` | มี GIN Index ทั้งคู่ |
| `content_hash` | `TEXT NOT NULL UNIQUE` | SHA-256 Hex 64 ตัวอักษรของ `(entry_kind, title, content)` แบบ Length-prefixed |
| `embedding` | `REAL[] NOT NULL DEFAULT '{}'` | Vector แบบ Standard PostgreSQL `float4[]` |
| `embedding_dim` | `INTEGER NOT NULL DEFAULT 0` | จำนวนมิติ (CHECK `>= 0`) |
| `embedding_model` | `TEXT NOT NULL DEFAULT ''` | ชื่อ Model ที่สร้าง Embedding |
| `confidence` | `REAL NOT NULL DEFAULT 1.0` | ถูก Clamp ในช่วง `0.0..=1.0` |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | `updated_at` เปลี่ยนทุกครั้งที่ Upsert |

Indexes: `entry_kind`, `source_task_id`, GIN บน `tags` และ `tech_stack`, และ `created_at DESC`

**รองรับ PostgreSQL มาตรฐาน:** Image `postgres:16-alpine` มาตรฐานไม่มี `pgvector` จึงไม่มีการรัน `CREATE EXTENSION` ใน Migration นี้ Embedding ถูกเก็บเป็น `REAL[]` และคำนวณ Cosine + Lexical Hybrid Score ใน Rust บน Candidate Set ที่จำกัดขนาด

**เส้นทางอัปเกรด pgvector (ไม่บังคับ):** Migration มีตัวอย่างคำสั่งแบบ Comment ไว้สำหรับ Operator ที่ใช้ PostgreSQL ที่มี `pgvector`:

```sql
CREATE EXTENSION IF NOT EXISTS vector;
ALTER TABLE semantic_memory_entries ADD COLUMN IF NOT EXISTS embedding_vec vector(1536);
UPDATE semantic_memory_entries
   SET embedding_vec = embedding::vector
 WHERE embedding_dim = 1536
   AND array_length(embedding, 1) = 1536
   AND embedding_vec IS NULL;
CREATE INDEX IF NOT EXISTS idx_semantic_memory_embedding_hnsw
    ON semantic_memory_entries USING hnsw (embedding_vec vector_cosine_ops)
    WHERE embedding_vec IS NOT NULL;
```

> หมายเหตุ: คำสั่ง pgvector ด้านบนไม่ถูก Execute อัตโนมัติ เพราะไม่ใช่ทุก Deployment ที่ติดตั้ง Extension นี้ และมิติต้องตรงกับ Embedding ที่ใช้งานจริง (ตัวอย่างใช้ 1536 มิติ)

### 1.2 Embedders: `crates/apex-agent/src/semantic_memory.rs`

โมดูลนี้มี Trait `Embedder` (`model_name()`, `embed(text)`) และ Backend สองแบบ:

| Backend | Model name | ค่าใช้จ่าย/เครือข่าย | รายละเอียด |
| :--- | :--- | :--- | :--- |
| `LocalHashEmbedder` | `apex-local-hash-v1` | ฟรี ไม่มี I/O เครือข่าย | Feature-hashing 256 มิติแบบกำหนดแน่นอน (FNV-1a) จาก Word token, Character trigram, CVE/CWE ID และ URL path แล้ว L2-normalize ใช้งานได้ทันทีโดยไม่ต้องมี API Key |
| `RemoteOpenAiEmbedder` | ตาม `APEX_EMBEDDING_MODEL` (ค่าเริ่มต้น `text-embedding-3-small`) | ต้องตั้งค่าและเรียก Endpoint ภายนอก | ไคลเอนต์ OpenAI-compatible `POST {base_url}/embeddings` แบบ Opt-in |

ตัวแปรสภาพแวดล้อมของ `RemoteOpenAiEmbedder`:

| ตัวแปร | ความหมาย |
| :--- | :--- |
| `APEX_EMBEDDING_BASE_URL` | Base URL ของ Embedding API (เว้นว่าง = ปิด Remote Embedder) |
| `APEX_EMBEDDING_API_KEY` | API Key (ไม่ถูก Log หรือพิมพ์ออกมา; ส่งเป็น Bearer เท่านั้น) |
| `APEX_EMBEDDING_MODEL` | ชื่อ Model (ค่าเริ่มต้น `text-embedding-3-small`) |
| `APEX_LLM_PRIVATE_ENDPOINTS` | Allowlist ของ `host` หรือ `host:port` คั่นด้วยจุลภาคสำหรับ Endpoint ภายใน |

**SSRF Guard ของ `RemoteOpenAiEmbedder`:**

- ตรวจ URL ก่อนส่งคำขอ (`validate_embedding_endpoint_url_with`) และปฏิเสธ Loopback, RFC 1918, CGNAT, Link-local, Cloud Metadata, IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`) และ 6to4 (`2002::/16`) โดยใช้ Helper ร่วมใน `apex-sandbox` (`is_default_denied_addr`, `unmap_ip`, `nat64_embedded_v4`) — ไม่ได้กำหนดช่วง IP ใหม่เอง
- อนุญาต Ollama `127.0.0.1:11434` / `localhost:11434` โดยไม่ต้องใส่ Allowlist และอนุญาต Endpoint ภายในที่ระบุใน `APEX_LLM_PRIVATE_ENDPOINTS` เท่านั้น
- ตรวจ DNS ซ้ำ ณ เวลา Dial ผ่าน Custom Resolver (`EmbeddingSsrfResolver`) เพื่อกัน DNS Rebinding
- ปฏิเสธ Cross-origin Redirect และ Redirect ไปยัง Non-public Address, จำกัด Redirect สูงสุด 5 ครั้ง
- Timeout: Connect 10 วินาที, Total 30 วินาที; ขนาด Response สูงสุด 4 MiB (อ่านแบบ Streaming)

โมดูลนี้ยังมี Helper สำหรับ Distill (`distill_finding_to_memory`, `distill_lesson_to_memory`), จัดรูปแบบ Recall สำหรับ Planner (`format_recall_for_planner` โดยมี Provenance tag `[Memory #<id> | kind=… | score=…]`) และนิยาม Tool `recall_similar_memory` (`query`, `tech_stack`, `entry_kind` เป็น `finding`/`lesson`, `limit` 1–50 ค่าเริ่มต้น 5)

### 1.3 Store, Deduplication และ Hybrid Scoring

`crates/apex-db/src/semantic_memory.rs` กำหนด `SemanticMemoryStore` ผ่าน `DB::semantic_memory()`:

- **Upsert:** ตรวจ `entry_kind`, `title`, `content`, Embedding ห้ามมี `NaN`/`Infinity`, Clamp `confidence` และ `embedding_dim`; คำนวณ `content_hash` จาก `(entry_kind, title, content)` โดย Trim/Lowercase kind และ Trim title/content พร้อม Length-prefixed framing
- **Conflict handling:** `ON CONFLICT (content_hash) DO UPDATE` รวม `tags`/`tech_stack` แบบ Union, เก็บ `source_task_id` เดิมหากค่าใหม่ว่าง, อัปเดต Embedding เฉพาะเมื่อ `embedding_dim > 0` (ไม่ลบ Embedding เดิมด้วยเวกเตอร์ว่าง) และอัปเดต `confidence`, `updated_at`
- **Search filters:** `entry_kind`, `exclude_task_id`, `tech_stack_any` (ใช้ `&&` overlap), `min_score`; ดึง Candidate เรียง `updated_at DESC, id DESC` โดย `candidate_limit` เริ่มต้น 500 สูงสุด 2000
- **Scoring:** Cosine similarity (คืน 0 เมื่อ Vector ว่าง/คนละมิติ/Norm ศูนย์/มี Non-finite) ถูก Clamp เป็น `[0,1]`; Lexical overlap คิดจาก `0.65 * (สัดส่วน Query Token ที่พบในทุก Field) + 0.35 * (สัดส่วน Query Token ที่พบใน title/tags/tech_stack)`; `hybrid_score = (0.70 * vector + 0.30 * lexical) * confidence` เมื่อมี Vector ที่ใช้ร่วมกันได้ และใช้ `lexical * confidence` เมื่อไม่มี Vector
- **Limits:** Store Search limit เริ่มต้น 10 สูงสุด 100; REST API Clamp `limit` เป็น `1..=50` (ค่าเริ่มต้น 10) และไม่สนใจค่าที่ไม่ใช่ตัวเลข (ใช้ค่าเริ่มต้น)
- **Operations:** `upsert_entry`, `search`, `stats` (`total_entries`, `by_kind`, `distinct_tasks`, `distinct_embedding_models`), `delete_entry`, `list_by_task` / `list_by_source_task_id`

### 1.4 REST API: `/api/memory/*`

Handler อยู่ใน `crates/apex-server/src/handlers/memory.rs` ทุก Route ต้องยืนยันตัวตน (`Perm::Authenticated`) และต้องขึ้นทะเบียน Static Route (`/api/memory/search`, `/api/memory/stats`) ก่อน Parameter Route `/api/memory/{id}`

| Method & Path | หน้าที่ | Query / Body / Result |
| :--- | :--- | :--- |
| `GET /api/memory/search` | ค้นหาความจำข้าม Task แบบ Hybrid | Query: `q` (จำเป็น, สูงสุด 4,000 ตัวอักษร), `entry_kind`, `tech_stack` (คั่นด้วยจุลภาค สูงสุด 32 ค่า), `exclude_task_id`, `limit` → `{query, limit, count, hits}` โดยแต่ละ Hit มี `entry`, `score`, `vector_score`, `lexical_score` |
| `POST /api/memory/index-task/{id}` | Distill Findings ที่ยืนยันแล้วและ Lessons ของ Task เข้าสู่ความจำ |body: ไม่มี; ผลลัพธ์ `{task_id, indexed, entries}` ดึง Findings สูงสุด 200 รายการ (`status=confirmed`) และ Lessons ที่ `support > 0` สูงสุด 200 รายการ แล้วใช้ `LocalHashEmbedder` |
| `GET /api/memory/stats` | สถิติของคลังความจำ | `{total_entries, by_kind, distinct_tasks, distinct_embedding_models}` |
| `DELETE /api/memory/{id}` | ลบ Entry ตาม ID | `{deleted: true, id}` หรือ HTTP 404 หากไม่พบ |

ตัวอย่าง:

```bash
# ค้นหา Memory ที่เกี่ยวกับ SQL injection บน PostgreSQL
curl -sS -H "Authorization: Bearer $APEX_API_TOKEN" \
  "http://127.0.0.1:8787/api/memory/search?q=sql%20injection%20postgres&entry_kind=finding&tech_stack=postgresql&limit=10"

# Index Findings/Lessons ของ Task 42
curl -sS -X POST -H "Authorization: Bearer $APEX_API_TOKEN" \
  "http://127.0.0.1:8787/api/memory/index-task/42"

# ดูสถิติและลบ Entry
curl -sS -H "Authorization: Bearer $APEX_API_TOKEN" "http://127.0.0.1:8787/api/memory/stats"
curl -sS -X DELETE -H "Authorization: Bearer $APEX_API_TOKEN" "http://127.0.0.1:8787/api/memory/17"
```

หมายเหตุ: Handler ปัจจุบันใช้ `LocalHashEmbedder` เป็นค่าเริ่มต้นเพื่อให้ค้นหาได้ทันทีโดยไม่มีค่าใช้จ่ายและไม่ต้องตั้งค่า API Key; `RemoteOpenAiEmbedder` เป็นทางเลือก Opt-in ใน Crate `apex-agent` ที่ผ่าน SSRF Guard ตามนโยบายเดียวกับ LLM Endpoint

---

## 2. White-Box ↔ Live Surface Correlation

ส่วนนี้เชื่อม Static Route Inventory จากซอร์สโค้ด (White-Box) เข้ากับ Traffic ที่ Recording Proxy สังเกตได้ (Black-Box) เพื่อให้ Agent จัดลำดับความสำคัญของเส้นทางที่ยังไม่ถูกทดสอบและ Endpoint ที่ซ่อนอยู่

### 2.1 Provenance Storage: Migration `0034_asset_source_provenance.sql`

Migration `crates/apex-db/migrations/0034_asset_source_provenance.sql` ถูกขึ้นทะเบียนใน `crates/apex-db/src/migrate.rs` และสร้างตาราง `source_routes`:

| คอลัมน์ | ชนิด | หมายเหตุ |
| :--- | :--- | :--- |
| `id` | `BIGSERIAL PRIMARY KEY` | รหัส Route |
| `task_id` | `TEXT NOT NULL` | Task ที่เป็นเจ้าของ Route |
| `asset_id` | `BIGINT` (nullable) | เชื่อมกับ Asset เมื่อทราบ |
| `repo_name` | `TEXT NOT NULL DEFAULT ''` | ชื่อ Repository/Component |
| `file_path`, `line_number` | `TEXT`, `INTEGER` | ตำแหน่งในซอร์สโค้ด |
| `http_method` | `TEXT NOT NULL DEFAULT 'ANY'` | HTTP Method หรือ `ANY` |
| `route_pattern` | `TEXT NOT NULL` | Route ดั้งเดิมจากซอร์ส |
| `normalized_template` | `TEXT NOT NULL` | Template มาตรฐาน เช่น `/api/users/{param}` |
| `handler_symbol` | `TEXT NOT NULL DEFAULT ''` | ชื่อ Handler (ถ้าดึงได้) |
| `auth_middleware` | `TEXT NOT NULL DEFAULT ''` | Hint ของ Middleware/Guard ที่เกี่ยวกับ Auth |
| `params_json` | `JSONB NOT NULL DEFAULT '[]'` | พารามิเตอร์ของ Route |
| `linked_exchange_ids` | `BIGINT[] NOT NULL DEFAULT '{}'` | Exchange ID ที่เชื่อมโยง |
| `created_at`, `updated_at` | `TIMESTAMPTZ` | เวลา |

Unique Index `uq_source_routes_identity (task_id, http_method, normalized_template, file_path, line_number)` และ Index บน `task_id`, `normalized_template`, `asset_id`

### 2.2 Persistence & Normalization: `crates/apex-db/src/source_surface.rs`

Types หลัก: `SourceRoute`, `TrafficSurfaceEndpoint`, `MatchedSourceRoute`, `SourceSurfaceDiff`

- **Method normalization:** Trim/Uppercase; ค่า `*`, `ALL` หรือค่าว่าง → `ANY`
- **Template normalization (`normalize_route_template`):** ตัด Scheme/Authority (`https://host:port`), ตัด Query/Fragment (เฉพาะนอกวงเล็บ), ตัด Anchor `^`/`$`, ยุบ `/` ซ้ำและตัด `/` ท้าย, แปลง Express `:param`, OpenAPI/Axum `{param}`, Flask/Django `<type:param>`, Regex group, Wildcard, Numeric ID และ UUID เป็น `{param}`; รองรับ Placeholder ฝังใน Segment เช่น `report-{id}.json`
- **DB operations:** `upsert_source_routes` (Transaction เดียว, Conflict update: `asset_id = COALESCE`, เก็บ `repo_name`/`handler_symbol`/`auth_middleware` เดิมหากค่าใหม่ว่าง, รวม `linked_exchange_ids` แบบ Dedup), `list_source_routes` (เรียง `file_path`, `line_number`, `id`; default limit 500, max 10,000), `link_exchange_ids` (ผนวกแบบ Dedup), `delete_task_source_routes`
- **Correlation (`correlate_routes_with_traffic`):** Normalize ทั้ง Method และ Template ของทั้ง Route และ Traffic แล้วจับคู่เมื่อ Template เท่ากันและ Method เข้ากัน (`route == traffic`, หรือฝั่งใดฝั่งหนึ่งเป็น `ANY`) จากนั้นแบ่งผลเป็น:
  - `matched` — Route ที่มี Traffic จริง พร้อม `matched_endpoints`, `hit_count`, `status_codes`, `sample_exchange_ids`
  - `code_only` — Route ในโค้ดที่ไม่มี Traffic สังเกตได้ (จุดบอด/เส้นทางที่ยังไม่ถูกทดสอบ)
  - `traffic_only` — Endpoint ใน Traffic ที่ไม่มี Route ในโค้ด (Shadow/Undocumented Endpoint รวมถึง Path เดียวกันแต่คนละ Method)
  - `total_code_routes`, `total_traffic_endpoints`, `coverage_ratio = matched / max(total_code_routes, 1)`

> การจับคู่เป็นแบบระวังตัว (Conservative): Recorder อาจ Promote เฉพาะ Numeric Segment เป็น Parameter ดังนั้น Route ที่มี Parameter แบบ Non-numeric อาจยังปรากฏใน `code_only` และต้องตรวจต่อด้วยมือ/Agent

### 2.3 Static Route Extraction: `crates/apex-agent/src/source_surface.rs`

Extractor รองรับ **6 กลุ่ม Framework** ผ่าน `extract_routes_from_source` และ `extract_routes_from_dir`:

| # | กลุ่มเฟรมเวิร์ก | ตัวอย่างที่รองรับ | ค่า `framework` |
| :--- | :--- | :--- | :--- |
| 1 | JS/TS Routers | Express/Fastify/Koa/Hono (`app.get`, `router.post`, chained `router.route().get()`) | `js-router` |
| 2 | Next.js | App Router (`app/**/route.ts`, `export GET/POST/...`) และ Pages API (`pages/api/**`, `req.method`) | `nextjs-app`, `nextjs-pages` |
| 3 | Python | FastAPI/Flask (`@app.get(...)`, `@router.route(..., methods=[...])`, `Depends`/`Security`) | `fastapi`, `flask` |
| 4 | Rust | Axum/Actix (`#[get("/...")]`, `.route(...)`, `.route_service(...)`, `web::get().to(...)`) | `axum`, `actix` |
| 5 | Go | Gin/Echo/Fiber/net-http (`r.GET`, `http.HandleFunc`, Go 1.22 `"POST /path"`, Gorilla `.Methods(...)`) | `go-router`, `go-nethttp` |
| 6 | Java/Kotlin | Spring Boot (`@GetMapping`/`@PostMapping`/`@RequestMapping`, Class-level Prefix, `RequestMethod.*`) | `spring` |

ข้อจำกัดและความปลอดภัยของ Extractor:

- อ่านไฟล์ได้สูงสุด 512 KiB ต่อไฟล์; Tool `max_files` เริ่มต้น 5,000 สูงสุด 20,000
- ข้าม `.git`, `node_modules`, `target`, `vendor`, `dist`, `.next`, `__pycache__`, `.venv`, `venv`, Directory ของ Test และไฟล์ Test/Spec/`*.d.ts`/`*.min.js`/`conftest.py`/`tests.rs` รวมทั้ง Symlink
- จำกัด Path ให้อยู่ใน Working Directory ของ Worker (`resolve_confined_target`) และไม่ตาม Symlink (`open_options_no_follow`)
- ตัด Route ซ้ำด้วย `(file_path, line_number, http_method, route_pattern)`
- JSON Tool Output จำกัด 2,000 Route; Markdown Summary จำกัด 100 แถวต่อส่วน
- Route metadata (Path, Handler, Middleware, File) และ Live Traffic เป็น **ข้อมูลที่ไม่น่าเชื่อถือ (Untrusted Data)** Tool `ingest_source_routes` และ `correlate_code_traffic` ไม่อยู่ใน `trusted_tool_names()` จึงถูกห่อ Framing เป็นข้อมูลจากเครื่องมือตามปกติ

Tools สำหรับ Agent:

| Tool | Read-only | Input |
| :--- | :--- | :--- |
| `ingest_source_routes` | ไม่ใช่ (อาจเขียน Facts) | `path`, `max_files`, `record_facts` (เริ่มต้น `true`, บันทึก Route เป็น `tool_output` Fact แบบ Dedup เมื่อมี Exploration graph), `repo_name` (ไม่บังคับ) → `total_routes`, `truncated`, `by_framework`, `routes`, `routes_upserted`, และ `facts_written`/`facts_existing`/`fact_errors` |
| `correlate_code_traffic` | ใช่ | `source_path`, `max_files`, `code_routes` (ถ้าไม่ส่งจะสแกน `source_path`), `live_endpoints` (จำเป็น), `include_matched` → `total_code_routes`, `total_live_endpoints`, `matched_count`, `untested_count`, `shadow_count`, `untested_code_routes`, `shadow_live_endpoints`, และ `summary_markdown` |
| `recall_similar_memory` | ใช่ | `query` (จำเป็น), `tech_stack` (ไม่บังคับ), `entry_kind` (`finding`/`lesson`), `limit` (1–50, ค่าเริ่มต้น 5) → ข้อความ Provenance tag `[Memory #<id> | kind=… | score=…]` จากความจำข้าม Task (ไม่รวม Task ปัจจุบัน) |

Tool ทั้งสามถูก seed ลงตาราง `tools` และผูกกับ `planner`/`worker` โดย `crates/apex-server/src/tool_registry.rs` (`seed_tools` และ `ToolRegistry::resolve`); Adapter ฝั่ง Server อยู่ใน `crates/apex-server/src/agent_tools.rs` (`source_and_memory_tools` ซึ่งถูกเชื่อมเข้ากับ `role_tools` และ `conversation_role_tools` ร่วมกับชุด Tool อื่นใน `crates/apex-server/src/agent_tools_extra.rs`) — `ingest_source_routes` บันทึก Route ลง `source_routes` และ Facts (เมื่อมี Task context), `recall_similar_memory` ค้นผ่าน `SemanticMemoryStore` + `LocalHashEmbedder`

### 2.4 REST API: `/api/tasks/{id}/source-routes` และ `/api/tasks/{id}/source-surface-diff`

Handler อยู่ใน `crates/apex-server/src/handlers/source_surface.rs` ทุก Route ต้องยืนยันตัวตน (`Perm::Authenticated`) และประสานกับ `crates/apex-agent/src/source_surface.rs` (ผ่าน Skill `codeaudit` Phase 1.5) และ `crates/apex-db/src/source_surface.rs`:

| Method & Path | หน้าที่ | รายละเอียด |
| :--- | :--- | :--- |
| `POST /api/tasks/{id}/source-routes` | นำเข้า White-Box Route Inventory แบบ Batch | ต้องมี `repo_name` และ `routes` ไม่ว่าง (สูงสุด 2,000 Route ต่อ Batch); ตรวจ `file_path` ปฏิเสธ `..` และแปลง `\` เป็น `/`, Normalize `http_method` และ `route_pattern`; Upsert ลง `source_routes` คืนจำนวนที่นำเข้าและรายการ Route |
| `GET /api/tasks/{id}/source-routes?limit=` | รายการ Route ที่เก็บไว้ของ Task | ค่าเริ่มต้น `limit=100` (DB Clamp ตามขีดจำกัด) |
| `GET /api/tasks/{id}/source-surface-diff?host=&limit=` | เทียบ Route ในโค้ดกับ Live Traffic Surface ของ `host` | `host` จำเป็น; ดึง Traffic Surface ของ Host (default `limit=100`) แล้วคำนวณ Diff คืน `task_id`, `host`, `coverage_ratio`, `matched`, `code_only`, `traffic_only` |

ตัวอย่าง:

```bash
# นำเข้า Route Inventory ของ Task 42
curl -sS -X POST -H "Authorization: Bearer $APEX_API_TOKEN" \
  -H "Content-Type: application/json" \
  "http://127.0.0.1:8787/api/tasks/42/source-routes" \
  -d '{
    "repo_name": "web-app",
    "routes": [
      {
        "file_path": "src/routes/users.ts",
        "line_number": 18,
        "http_method": "GET",
        "route_pattern": "/api/users/:id",
        "handler_symbol": "getUser",
        "auth_middleware": "requireAuth"
      }
    ]
  }'

# ดูรายการ Route และเทียบกับ Traffic ของ app.example.com
curl -sS -H "Authorization: Bearer $APEX_API_TOKEN" \
  "http://127.0.0.1:8787/api/tasks/42/source-routes?limit=100"
curl -sS -H "Authorization: Bearer $APEX_API_TOKEN" \
  "http://127.0.0.1:8787/api/tasks/42/source-surface-diff?host=app.example.com&limit=100"
```

การอ่านผล Diff:

- `matched` — เส้นทางที่ทั้งโค้ดและ Traffic มีอยู่ ควรตรวจต่อว่ามีช่องโหว่หรือไม่ ไม่ได้หมายความว่าปลอดภัย
- `code_only` — เส้นทางในโค้ดที่ยังไม่เห็น Traffic เหมาะสำหรับจัดลำดับความสำคัญในการทดสอบเจาะลึก
- `traffic_only` — Endpoint ที่เห็นใน Traffic แต่ไม่มีในโค้ด ควรถือเป็น Entry Point ชั้นหนึ่งและตรวจย้อนจาก Request/Response ที่บันทึกไว้

---

## 3. การทดสอบที่เกี่ยวข้อง

- `cargo test -p apex-db semantic_memory` — Hash/Scoring/Ranking และตรวจว่า `0033_semantic_memory.sql` ขึ้นทะเบียนและไม่รัน `CREATE EXTENSION` โดยไม่ตั้งใจ
- `cargo test -p apex-db source_surface` — Normalization และการแบ่ง `matched`/`code_only`/`traffic_only`/`coverage_ratio`
- `cargo test -p apex-agent semantic_memory` — `LocalHashEmbedder`, SSRF guard และ Recall formatting
- `cargo test -p apex-agent source_surface` — Extraction ข้าม 6 กลุ่มเฟรมเวิร์ก, Directory walker และ Tool contracts
- `cargo test -p apex-server memory` · `cargo test -p apex-server source_surface` — Handler validation และ API contracts

> งาน Database Integration ต้องมี `APEX_TEST_DATABASE_URL` ชี้ไปยัง Role ที่สร้าง Database ได้; หากไม่ตั้งค่า เทสต์ที่ต้องใช้ PostgreSQL จะข้ามตัวเอง
