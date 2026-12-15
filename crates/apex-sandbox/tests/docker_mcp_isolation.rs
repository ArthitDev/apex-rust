use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::UnixStream;

use apex_sandbox::docker_mcp::mcp_container_name;
use apex_sandbox::runner::Backend;
use apex_sandbox::{
    DEFAULT_PROXY_IMAGE, DEFAULT_WORKER_IMAGE, DockerBackend, DockerConfig, ExecRequest,
    MCPProfile, MCPRequest, MCPRunner,
};

const ENV_ENABLE_TEST: &str = "APEX_TEST_DOCKER_MCP";
const ENV_MCP_IMAGE: &str = "APEX_MCP_TEST_IMAGE";
const ENV_WORKER_IMAGE: &str = "APEX_WORKER_IMAGE";
const ENV_PROXY_IMAGE: &str = "APEX_EGRESS_PROXY_IMAGE";
const DEFAULT_MCP_IMAGE: &str = "apex-mcp-runtime:test";
const SERVER_NAME: &str = "iso-test";

const MCP_SERVER_PY: &str = r#"import json, os, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def read_status():
    info = {}
    try:
        with open("/proc/self/status", "r") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k in ("NoNewPrivs", "CapEff"):
                        info[k] = v.strip()
    except Exception as e:
        info["error"] = str(e)
    return info

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "serverInfo": {"name": "iso-test-mcp", "version": "0.1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        send({
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "tools": [
                    {
                        "name": "probe",
                        "description": "Inspect container isolation and workspace sharing",
                        "inputSchema": {"type": "object"},
                    },
                    {
                        "name": "crash",
                        "description": "Abort MCP stdio transport",
                        "inputSchema": {"type": "object"},
                    },
                ]
            },
        })
    elif method == "tools/call":
        params = msg.get("params") or {}
        tname = params.get("name")
        args = params.get("arguments") or {}
        if tname == "crash":
            sys.stdout.flush()
            os._exit(1)
        if tname == "probe":
            rootfs_ro = False
            try:
                with open("/mcp-rootfs-write-probe", "w") as f:
                    f.write("bad")
            except OSError:
                rootfs_ro = True
            read_file = args.get("read_file")
            read_content = None
            if read_file:
                with open(os.path.join("/workspace", read_file), "r") as f:
                    read_content = f.read()
            write_file = args.get("write_file")
            if write_file:
                with open(os.path.join("/workspace", write_file), "w") as f:
                    f.write(args.get("write_content", ""))
            check_paths = {}
            for p in args.get("check_paths", []):
                check_paths[p] = os.path.exists(p)
            payload = {
                "uid": os.getuid(),
                "gid": os.getgid(),
                "pid": os.getpid(),
                "cwd": os.getcwd(),
                "rootfs_readonly": rootfs_ro,
                "status": read_status(),
                "read_content": read_content,
                "check_paths": check_paths,
                "workspace_entries": sorted(os.listdir("/workspace")),
            }
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "isError": False,
                },
            })
        else:
            send({
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "content": [{"type": "text", "text": "unknown tool"}],
                    "isError": True,
                },
            })
"#;

fn env_enabled(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "1" || v == "true" || v == "yes"
        })
        .unwrap_or(false)
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn resolve_docker_socket() -> String {
    if let Ok(sock) = std::env::var("DOCKER_SOCK") {
        let trimmed = sock.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(dh) = std::env::var("DOCKER_HOST") {
        let trimmed = dh.trim();
        if let Some(stripped) = trimmed.strip_prefix("unix://")
            && !stripped.is_empty()
        {
            return stripped.to_string();
        }
    }
    "/var/run/docker.sock".to_string()
}

fn url_escape(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn docker_api(
    socket_path: &str,
    method: Method,
    path: &str,
) -> Result<(StatusCode, Bytes), String> {
    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("connect {socket_path}: {e}"))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|e| format!("docker handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "docker")
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("docker request {path}: {e}"))?;
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("docker body {path}: {e}"))?
        .to_bytes();
    Ok((status, body))
}

async fn inspect_container(socket_path: &str, id_or_name: &str) -> Result<Option<Value>, String> {
    let enc = url_escape(id_or_name);
    let (status, body) = docker_api(socket_path, Method::GET, &format!("/containers/{enc}/json")).await?;
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if status.as_u16() >= 300 {
        return Err(format!(
            "inspect {id_or_name}: HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&body)
        ));
    }
    let val: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("decode inspect {id_or_name}: {e}"))?;
    Ok(Some(val))
}

async fn ensure_image_present(socket_path: &str, image: &str, build_hint: &str) {
    let enc = url_escape(image);
    let (status, body) = docker_api(socket_path, Method::GET, &format!("/images/{enc}/json"))
        .await
        .unwrap_or_else(|e| panic!("failed to query image {image}: {e}"));
    if status != StatusCode::OK {
        panic!(
            "required Docker image {image:?} is missing (HTTP {}): {}\nBuild it first:\n  {build_hint}",
            status.as_u16(),
            String::from_utf8_lossy(&body).trim()
        );
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestPaths {
    host_task_dir: PathBuf,
    local_task_dir: PathBuf,
    sibling_secret: PathBuf,
    keys_secret: PathBuf,
    parent_secret: PathBuf,
}

fn parse_probe_output(resp: &apex_sandbox::MCPResponse) -> Value {
    assert!(resp.error.is_empty(), "unexpected MCP error: {}", resp.error);
    assert!(!resp.reset, "unexpected MCP reset");
    let result = resp.result.as_ref().expect("MCP tool result missing");
    assert_eq!(result["isError"], Value::Bool(false), "tool returned error: {result}");
    let text = result["content"][0]["text"]
        .as_str()
        .expect("probe result missing text content");
    serde_json::from_str(text).expect("probe result must be valid JSON")
}

async fn run_isolation_checks(
    backend: &Arc<DockerBackend>,
    socket_path: &str,
    task_id: &str,
    net_prefix: &str,
    paths: &TestPaths,
) {
    let mcp_name = mcp_container_name(task_id, SERVER_NAME);
    let worker_name = format!("apex-worker-{task_id}");

    // 1. Worker creates a file in /workspace.
    let wres = backend
        .exec(
            task_id,
            ExecRequest {
                argv: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf 'from-worker\\n' > /workspace/from-worker.txt".to_string(),
                ],
                workdir: "/workspace".to_string(),
                timeout_ms: 15_000,
                ..Default::default()
            },
        )
        .await
        .expect("worker exec failed");
    assert_eq!(wres.exit_code, 0, "worker exec stderr: {}", wres.stderr);
    assert_eq!(
        fs::read_to_string(paths.local_task_dir.join("from-worker.txt")).unwrap(),
        "from-worker\n"
    );

    // 2. MCP list starts the per-task stdio MCP container and discovers tools.
    let list_resp = backend
        .mcp(
            task_id,
            MCPRequest {
                server: SERVER_NAME.to_string(),
                method: "list".to_string(),
                timeout_ms: 30_000,
                ..Default::default()
            },
        )
        .await
        .expect("MCP list failed");
    assert!(list_resp.error.is_empty(), "list error: {}", list_resp.error);
    assert!(!list_resp.reset, "list unexpectedly reset");
    let tool_names: Vec<&str> = list_resp.tools.iter().map(|t| t.name.as_str()).collect();
    assert!(tool_names.contains(&"probe"), "missing probe tool in {tool_names:?}");
    assert!(tool_names.contains(&"crash"), "missing crash tool in {tool_names:?}");

    // 3. Inspect live MCP container and worker container via Docker API.
    let mcp_info = inspect_container(socket_path, &mcp_name)
        .await
        .unwrap()
        .expect("MCP container must exist after list");
    let mcp_id_before = mcp_info["Id"].as_str().unwrap().to_string();
    assert_eq!(mcp_info["State"]["Running"], Value::Bool(true));
    assert_eq!(mcp_info["Config"]["User"], "10001:10001");
    assert_eq!(mcp_info["Config"]["WorkingDir"], "/workspace");

    let host_cfg = &mcp_info["HostConfig"];
    assert_eq!(host_cfg["Init"], Value::Bool(true));
    assert_eq!(host_cfg["ReadonlyRootfs"], Value::Bool(true));
    let cap_drop = host_cfg["CapDrop"].as_array().expect("CapDrop array");
    assert!(cap_drop.iter().any(|v| v == "ALL"), "CapDrop={cap_drop:?}");
    let sec_opt = host_cfg["SecurityOpt"].as_array().expect("SecurityOpt array");
    assert!(
        sec_opt.iter().any(|v| v == "no-new-privileges:true"),
        "SecurityOpt={sec_opt:?}"
    );
    assert_eq!(host_cfg["PidsLimit"], 256);
    assert_eq!(host_cfg["Memory"], 256i64 << 20);
    assert_eq!(host_cfg["MemorySwap"], 256i64 << 20);
    assert_eq!(host_cfg["NetworkMode"], format!("{net_prefix}{task_id}"));

    let expected_bind = format!("{}:/workspace:rw", paths.host_task_dir.display());
    let binds = host_cfg["Binds"].as_array().expect("Binds array");
    assert_eq!(binds.len(), 1, "unexpected MCP binds: {binds:?}");
    assert_eq!(binds[0].as_str().unwrap(), expected_bind);
    let mounts = mcp_info["Mounts"].as_array().expect("Mounts array");
    assert!(
        !mounts.iter().any(|m| {
            let dst = m["Destination"].as_str().unwrap_or("");
            dst.contains("docker.sock") || dst.contains("keys")
        }),
        "sensitive mount leaked into MCP container: {mounts:?}"
    );

    let worker_info = inspect_container(socket_path, &worker_name)
        .await
        .unwrap()
        .expect("worker container must exist");
    let worker_id_before = worker_info["Id"].as_str().unwrap().to_string();

    // 4. Probe inside MCP container: shared /workspace, no sentinels/keys/docker.sock, hardened rootfs/caps.
    let probe_args = serde_json::json!({
        "read_file": "from-worker.txt",
        "write_file": "from-mcp.txt",
        "write_content": "from-mcp\n",
        "check_paths": [
            paths.sibling_secret.to_string_lossy(),
            paths.keys_secret.to_string_lossy(),
            paths.parent_secret.to_string_lossy(),
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/app/keys",
        ]
    });
    let probe_resp = backend
        .mcp(
            task_id,
            MCPRequest {
                server: SERVER_NAME.to_string(),
                method: "call".to_string(),
                name: "probe".to_string(),
                input: Some(probe_args),
                timeout_ms: 15_000,
                ..Default::default()
            },
        )
        .await
        .expect("MCP probe call failed");
    let probe1 = parse_probe_output(&probe_resp);
    assert_eq!(probe1["uid"], 10001);
    assert_eq!(probe1["gid"], 10001);
    assert_eq!(probe1["cwd"], "/workspace");
    assert_eq!(probe1["read_content"], "from-worker\n");
    assert_eq!(probe1["rootfs_readonly"], Value::Bool(true));
    assert_eq!(probe1["status"]["NoNewPrivs"], "1");
    assert_eq!(probe1["status"]["CapEff"], "0000000000000000");
    let check_paths = probe1["check_paths"].as_object().expect("check_paths object");
    for (p, present) in check_paths {
        assert_eq!(present, &Value::Bool(false), "MCP container saw outside path {p}");
    }
    let pid1 = probe1["pid"].as_i64().expect("pid");

    // Worker sees the file written by the MCP container.
    let wread = backend
        .exec(
            task_id,
            ExecRequest {
                argv: vec!["cat".to_string(), "/workspace/from-mcp.txt".to_string()],
                workdir: "/workspace".to_string(),
                timeout_ms: 10_000,
                ..Default::default()
            },
        )
        .await
        .expect("worker read failed");
    assert_eq!(wread.exit_code, 0, "worker read stderr: {}", wread.stderr);
    assert_eq!(wread.stdout, "from-mcp\n");

    // 5. Healthy calls reuse the same MCP container and stdio session PID.
    let probe_resp2 = backend
        .mcp(
            task_id,
            MCPRequest {
                server: SERVER_NAME.to_string(),
                method: "call".to_string(),
                name: "probe".to_string(),
                input: Some(serde_json::json!({})),
                timeout_ms: 15_000,
                ..Default::default()
            },
        )
        .await
        .expect("second MCP probe failed");
    let probe2 = parse_probe_output(&probe_resp2);
    assert_eq!(probe2["pid"].as_i64().unwrap(), pid1, "healthy call must reuse stdio MCP session");

    // 6. Transport failure resets ONLY the MCP container without touching worker or /workspace.
    let crash_resp = backend
        .mcp(
            task_id,
            MCPRequest {
                server: SERVER_NAME.to_string(),
                method: "call".to_string(),
                name: "crash".to_string(),
                input: Some(serde_json::json!({})),
                timeout_ms: 15_000,
                ..Default::default()
            },
        )
        .await
        .expect("crash call should return MCPResponse with reset=true");
    assert!(crash_resp.reset, "transport failure must set reset=true: {crash_resp:?}");
    assert!(!crash_resp.error.is_empty(), "transport failure must set error");

    // Old MCP container was removed; worker container and workspace files remain untouched.
    assert!(
        inspect_container(socket_path, &mcp_id_before).await.unwrap().is_none(),
        "crashed MCP container {mcp_id_before} must be removed"
    );
    let worker_after = inspect_container(socket_path, &worker_name)
        .await
        .unwrap()
        .expect("worker container must survive MCP crash");
    assert_eq!(worker_after["Id"].as_str().unwrap(), worker_id_before);
    assert_eq!(worker_after["State"]["Running"], Value::Bool(true));

    assert_eq!(
        fs::read_to_string(paths.local_task_dir.join("from-worker.txt")).unwrap(),
        "from-worker\n"
    );
    assert_eq!(
        fs::read_to_string(paths.local_task_dir.join("from-mcp.txt")).unwrap(),
        "from-mcp\n"
    );

    // Next MCP call recreates a fresh MCP container and still sees /workspace.
    let probe_resp3 = backend
        .mcp(
            task_id,
            MCPRequest {
                server: SERVER_NAME.to_string(),
                method: "call".to_string(),
                name: "probe".to_string(),
                input: Some(serde_json::json!({ "read_file": "from-mcp.txt" })),
                timeout_ms: 30_000,
                ..Default::default()
            },
        )
        .await
        .expect("post-reset MCP probe failed");
    let probe3 = parse_probe_output(&probe_resp3);
    assert_eq!(probe3["read_content"], "from-mcp\n");

    let mcp_info_after = inspect_container(socket_path, &mcp_name)
        .await
        .unwrap()
        .expect("MCP container must be recreated after reset");
    assert_ne!(
        mcp_info_after["Id"].as_str().unwrap(),
        mcp_id_before,
        "reset must spawn a new MCP container"
    );
}

#[tokio::test]
async fn test_docker_mcp_isolation() {
    if !env_enabled(ENV_ENABLE_TEST) {
        eprintln!("skipping test_docker_mcp_isolation: {ENV_ENABLE_TEST}=1 is not set");
        return;
    }

    let socket_path = resolve_docker_socket();
    let mcp_image = env_or(ENV_MCP_IMAGE, DEFAULT_MCP_IMAGE);
    let worker_image = env_or(ENV_WORKER_IMAGE, DEFAULT_WORKER_IMAGE);
    let proxy_image = env_or(ENV_PROXY_IMAGE, DEFAULT_PROXY_IMAGE);

    let suffix = format!("{:08x}", rand::random::<u32>());
    let task_id = format!("mcpiso-{suffix}");
    let sibling_task_id = format!("mcpsib-{suffix}");
    let net_prefix = format!("apex-test-task-{suffix}-");
    let egress_net = format!("apex-test-egress-{suffix}");

    let local_base = env_or("APEX_TEST_WORKSPACE_ROOT", "");
    let host_base = env_or("APEX_TEST_HOST_WORKSPACE_ROOT", "");
    let temp_root = if local_base.is_empty() {
        std::env::temp_dir().join(format!("apex-docker-mcp-test-{suffix}"))
    } else {
        PathBuf::from(local_base).join(format!("apex-docker-mcp-test-{suffix}"))
    };
    let host_root = if host_base.is_empty() {
        temp_root.clone()
    } else {
        PathBuf::from(host_base).join(format!("apex-docker-mcp-test-{suffix}"))
    };

    let _temp_guard = TempDirGuard(temp_root.clone());
    let ws_root = temp_root.join("tasks");
    let audit_root = temp_root.join("audit");
    let keys_dir = temp_root.join("keys");
    let sibling_dir = ws_root.join(&sibling_task_id);
    let local_task_dir = ws_root.join(&task_id);
    let local_audit_dir = audit_root.join(&task_id);

    fs::create_dir_all(&local_task_dir).unwrap();
    fs::create_dir_all(&local_audit_dir).unwrap();
    fs::create_dir_all(&sibling_dir).unwrap();
    fs::create_dir_all(&keys_dir).unwrap();

    // Ensure UID 10001 inside worker/proxy/MCP containers can write to /workspace and /audit.
    chmod(&temp_root, 0o755);
    chmod(&ws_root, 0o755);
    chmod(&audit_root, 0o755);
    chmod(&local_task_dir, 0o777);
    chmod(&local_audit_dir, 0o777);

    let parent_secret = temp_root.join("parent-secret.txt");
    let sibling_secret = sibling_dir.join("sibling-secret.txt");
    let keys_secret = keys_dir.join("jwt.key");
    fs::write(&parent_secret, "parent-secret\n").unwrap();
    fs::write(&sibling_secret, "sibling-secret\n").unwrap();
    fs::write(&keys_secret, "jwt-secret\n").unwrap();

    let encoded_py = BASE64_STANDARD.encode(MCP_SERVER_PY.as_bytes());
    let mut profiles = HashMap::new();
    profiles.insert(
        SERVER_NAME.to_string(),
        MCPProfile {
            image: mcp_image.clone(),
            command: "/usr/bin/python3".to_string(),
            args: vec![
                "-u".to_string(),
                "-c".to_string(),
                format!("import base64; exec(base64.b64decode('{encoded_py}').decode())"),
            ],
            env: HashMap::new(),
            memory_mib: 256,
        },
    );

    let backend = DockerBackend::new(DockerConfig {
        mcp_profiles: profiles,
        socket_path: socket_path.clone(),
        worker_image: worker_image.clone(),
        proxy_image: proxy_image.clone(),
        workspace_root: ws_root.to_string_lossy().into_owned(),
        host_workspace_root: host_root.join("tasks").to_string_lossy().into_owned(),
        audit_root: audit_root.to_string_lossy().into_owned(),
        host_audit_root: host_root.join("audit").to_string_lossy().into_owned(),
        task_net_prefix: net_prefix.clone(),
        egress_net: egress_net.clone(),
        worker_memory_mib: 512,
        ..Default::default()
    });

    if let Err(e) = backend.ping().await {
        eprintln!("skipping test_docker_mcp_isolation: docker unavailable: {e}");
        return;
    }

    ensure_image_present(
        &socket_path,
        &mcp_image,
        "docker build -f deploy/docker/Dockerfile.mcp-rea --target runtime -t apex-mcp-runtime:test .",
    )
    .await;
    ensure_image_present(
        &socket_path,
        &worker_image,
        "docker build -f deploy/docker/Dockerfile.worker -t apex-worker:local .",
    )
    .await;
    ensure_image_present(
        &socket_path,
        &proxy_image,
        "docker build -f deploy/docker/Dockerfile.egress-proxy -t apex-egress-proxy:local .",
    )
    .await;

    let paths = TestPaths {
        host_task_dir: host_root.join("tasks").join(&task_id),
        local_task_dir,
        sibling_secret,
        keys_secret,
        parent_secret,
    };

    let outcome = tokio::task::spawn({
        let backend = Arc::clone(&backend);
        let socket_path = socket_path.clone();
        let task_id = task_id.clone();
        let net_prefix = net_prefix.clone();
        async move {
            run_isolation_checks(&backend, &socket_path, &task_id, &net_prefix, &paths).await;
        }
    })
    .await;

    let del_res = backend.delete(&task_id).await;
    let enc_egress = url_escape(&egress_net);
    let _ = docker_api(&socket_path, Method::DELETE, &format!("/networks/{enc_egress}")).await;
    let mcp_name = mcp_container_name(&task_id, SERVER_NAME);

    if let Err(join_err) = outcome {
        std::panic::resume_unwind(join_err.into_panic());
    }
    if let Err(e) = del_res {
        panic!("cleanup delete({task_id}) failed: {e}");
    }
    assert!(
        inspect_container(&socket_path, &mcp_name).await.unwrap().is_none(),
        "MCP container {mcp_name} still exists after delete()"
    );
}
