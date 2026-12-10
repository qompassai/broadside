//! The MCP Apps protocol proof (SEP-1865) for broadside.
//!
//! A scripted client drives the real binary over stdio through
//! two sessions against fixture state (a temp site tree and a
//! receipt log with two receipts):
//! - Session A declares `io.modelcontextprotocol/ui` in its
//!   client capabilities: discover must advertise the extension
//!   back, the receipt-log view must be the one `ui://` resource
//!   listable and readable with the Apps MIME type, and
//!   `broadside_status` must carry the `_meta.ui.resourceUri`
//!   link on its tools/list definition.
//! - Session B withholds the extension: `broadside_status` must
//!   still return the complete status as ordinary text,
//!   byte-identical to session A's — the App is an enhancement,
//!   never the only path.
//!
//! Plus adversarial reads: an unknown `ui://` URI is a typed
//! refusal, a URI-less read is refused at the guard, and a
//! receipt field carrying markup cannot break out of the
//! view's embedded JSON block.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use rmcp::ServerHandler;
use serde_json::{Value, json};

use broadside_mcp::app;
use broadside_mcp::config::Config;
use broadside_mcp::receipts::ReceiptLog;
use broadside_mcp::server::BroadsideServer;

// ---------- fixture state ----------

fn fixture(tag: &str) -> (PathBuf, Config) {
    let dir = std::env::temp_dir().join(format!("broadside-apps-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let site = dir.join("site");
    std::fs::create_dir_all(site.join("dist")).expect("site mkdir");
    std::fs::write(site.join("dist/index.html"), "<html>fixture</html>").expect("write dist");
    let cfg = Config {
        site_root: site,
        state_dir: dir.join("state"),
        base_url: "https://example.invalid".to_string(),
        deploy_target: dir.join("staging").display().to_string(),
        ssh_key: dir.join("no-key"),
        canary_signer_pubkey: None,
    };
    (dir, cfg)
}

/// Two receipts: a build and a verify whose gate detail carries
/// a markup payload (the breakout adversary).
fn seed_receipts(cfg: &Config) {
    let log: ReceiptLog = cfg.receipts();
    log.append(json!({
        "action": "build", "site_head": null, "inputs": {},
        "outputs": {"dist_hash": "fixturehash"},
        "gates": [], "result": "pass",
    }))
    .expect("build receipt");
    log.append(json!({
        "action": "verify", "site_head": null, "inputs": {},
        "outputs": {"dist_hash": "fixturehash"},
        "gates": [{"name": "injection", "result": "pass",
                   "detail": "</script><script>alert(1)</script>"}],
        "result": "pass",
    }))
    .expect("verify receipt");
}

// ---------- scripted client ----------

struct Session {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

fn spawn_session(cfg: &Config) -> Session {
    let mut child = Command::new(env!("CARGO_BIN_EXE_broadside-mcp"))
        .env(
            "BROADSIDE_STATE_DIR",
            cfg.state_dir.to_str().expect("state path"),
        )
        .env(
            "BROADSIDE_SITE_ROOT",
            cfg.site_root.to_str().expect("site path"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn broadside-mcp");
    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    Session {
        child,
        stdin,
        lines: rx,
    }
}

impl Session {
    fn request(&mut self, frame: &Value) -> Value {
        let mut line = frame.to_string();
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).expect("write frame");
        self.stdin.flush().expect("flush");
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(15))
            .expect("response within timeout");
        serde_json::from_str(&line).expect("response is JSON")
    }

    fn rpc(&mut self, id: u64, method: &str, params: Value, caps: &Value) -> Value {
        let mut params = params;
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": caps,
        });
        self.request(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
    }

    fn call_status(&mut self, id: u64, caps: &Value) -> String {
        let frame = self.rpc(
            id,
            "tools/call",
            json!({"name": "broadside_status", "arguments": {}}),
            caps,
        );
        let result = frame
            .get("result")
            .unwrap_or_else(|| panic!("no result: {frame}"));
        assert_ne!(
            result.get("isError").and_then(Value::as_bool),
            Some(true),
            "broadside_status errored: {frame}"
        );
        result["content"][0]["text"]
            .as_str()
            .expect("text content")
            .to_string()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn ui_caps() -> Value {
    json!({"io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}})
}

// ---------- validation half ----------

#[test]
fn capabilities_advertise_the_apps_extension() {
    let (_dir, cfg) = fixture("caps");
    let server = BroadsideServer::new(cfg);
    let info = server.get_info();
    let caps = &info.capabilities;
    assert!(caps.tools.is_some(), "tools capability kept");
    assert!(caps.resources.is_some(), "resources capability present");
    let extensions = caps.extensions.as_ref().expect("extensions advertised");
    let ui = extensions
        .get(app::UI_EXTENSION_ID)
        .expect("Apps extension advertised");
    assert_eq!(ui["mimeTypes"], json!([app::APP_MIME_TYPE]));
}

#[test]
fn receipt_log_renders_the_fixture_receipts() {
    let (dir, cfg) = fixture("render");
    seed_receipts(&cfg);
    let html = app::render_receipt_log(&cfg).expect("render");
    assert!(html.contains("Deploy receipt log"), "page title present");
    assert!(
        html.contains("\"action\":\"build\""),
        "build receipt in payload"
    );
    assert!(
        html.contains("\"action\":\"verify\""),
        "verify receipt in payload"
    );
    assert!(
        html.contains("\\u003c/script>"),
        "markup payload escaped in the embedded block"
    );
    assert_eq!(
        html.matches("</script>").count(),
        2,
        "only the template's own closing script tags are literal"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn apps_session_negotiates_fetches_and_falls_back() {
    let (dir, cfg) = fixture("proto");
    seed_receipts(&cfg);
    let caps = ui_caps();

    // Session A — the client declares the Apps extension.
    let mut a = spawn_session(&cfg);
    let discover = a.rpc(1, "server/discover", json!({}), &caps);
    let result = discover
        .get("result")
        .unwrap_or_else(|| panic!("discover: {discover}"));
    assert_eq!(
        result["capabilities"]["extensions"]["io.modelcontextprotocol/ui"]["mimeTypes"],
        json!(["text/html;profile=mcp-app"]),
        "discover advertises the Apps extension: {discover}"
    );
    assert!(
        result["capabilities"]["resources"].is_object(),
        "resources capability advertised"
    );

    let frame = a.rpc(2, "resources/list", json!({}), &caps);
    let resources = frame["result"]["resources"]
        .as_array()
        .expect("resources array");
    let apps: Vec<&Value> = resources
        .iter()
        .filter(|r| r["uri"].as_str().unwrap_or("").starts_with("ui://"))
        .collect();
    assert_eq!(apps.len(), 1, "exactly one ui:// surface: {resources:?}");
    let resource = apps[0];
    assert_eq!(resource["uri"], app::RECEIPT_LOG_URI);
    assert_eq!(resource["mimeType"], app::APP_MIME_TYPE);
    assert_eq!(
        resource["_meta"]["ui"]["csp"]["connectDomains"],
        json!([]),
        "resource _meta.ui carries the no-external-origins CSP"
    );
    assert_eq!(resource["_meta"]["ui"]["permissions"], json!({}));

    let frame = a.rpc(
        3,
        "resources/read",
        json!({"uri": app::RECEIPT_LOG_URI}),
        &caps,
    );
    let contents = frame["result"]["contents"]
        .as_array()
        .expect("contents array");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["mimeType"], app::APP_MIME_TYPE);
    assert_eq!(
        contents[0]["_meta"]["ui"]["csp"]["connectDomains"],
        json!([]),
        "read content carries the same CSP _meta"
    );
    let html = contents[0]["text"].as_str().expect("html text");
    assert!(html.contains("\"action\":\"build\""), "view is live data");
    assert!(
        html.contains("id=\"receipt-data\""),
        "payload block present"
    );

    let frame = a.rpc(4, "tools/list", json!({}), &caps);
    let tools = frame["result"]["tools"].as_array().expect("tools array");
    let status_tool = tools
        .iter()
        .find(|t| t["name"] == "broadside_status")
        .expect("broadside_status served");
    assert_eq!(
        status_tool["_meta"]["ui"]["resourceUri"],
        app::RECEIPT_LOG_URI,
        "the tool links its App resource"
    );

    let text_a = a.call_status(5, &caps);
    let status_a: Value = serde_json::from_str(&text_a).expect("status json");
    assert_eq!(status_a["receipts"]["count"], json!(2));
    drop(a);

    // Session B — the client withholds the extension entirely.
    let mut b = spawn_session(&cfg);
    b.rpc(1, "server/discover", json!({}), &json!({}));
    let text_b = b.call_status(2, &json!({}));
    assert_eq!(
        text_a, text_b,
        "broadside_status text is byte-identical with and without the extension"
    );
    drop(b);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------- adversarial half ----------

#[test]
fn unknown_resource_read_is_a_typed_refusal() {
    let (_dir, cfg) = fixture("refusal");
    let mut s = spawn_session(&cfg);
    s.rpc(1, "server/discover", json!({}), &json!({}));
    let frame = s.rpc(
        2,
        "resources/read",
        json!({"uri": "ui://broadside/nope"}),
        &json!({}),
    );
    let error = frame.get("error").expect("error frame");
    assert_eq!(error["code"], -32602, "invalid params: {frame}");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or("")
            .contains("ui://broadside/nope"),
        "message names the unknown URI: {frame}"
    );
    drop(s);
}

#[test]
fn read_without_uri_is_refused_at_the_guard() {
    let (_dir, cfg) = fixture("guard");
    let mut s = spawn_session(&cfg);
    s.rpc(1, "server/discover", json!({}), &json!({}));
    let frame = s.rpc(2, "resources/read", json!({}), &json!({}));
    let error = frame.get("error").expect("error frame");
    assert_eq!(error["code"], -32602, "guard params error: {frame}");
    assert_eq!(error["message"], "resources/read requires a uri");
    drop(s);
}
