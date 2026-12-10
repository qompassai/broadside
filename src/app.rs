//! The MCP Apps surface (SEP-1865, `io.modelcontextprotocol/ui`).
//!
//! One read-only App: the deploy receipt log + status view. The
//! server advertises the Apps extension in its capabilities,
//! declares the view as an ordinary `ui://` resource carrying
//! the Apps MIME type, and links it from `broadside_status` via
//! the tool's `_meta.ui.resourceUri`. The HTML is a single
//! self-contained file (no external origins — the resource's
//! `_meta.ui.csp` allows none) rendered at read time from a
//! fresh `broadside_status` snapshot plus the chain-verified
//! receipt log; when a host's bridge answers, the page can
//! refresh itself by calling `broadside_status` through the
//! host.
//!
//! Bound on the read's cost: a resource read never runs
//! `broadside_live_check`, `broadside_build`, `broadside_verify`,
//! or `broadside_deploy` — it appends no receipt and touches no
//! network. The latest live_check outcome rides in the view as
//! its receipt (in the log and in status's `latest` roll),
//! exactly as recorded.
//!
//! Graceful degradation is structural, not a fallback path:
//! `broadside_status` keeps returning the complete status as
//! its ordinary text result whether or not the client declared
//! the extension. The App is an enhancement for hosts that
//! render it, never the only path to the data.

use rmcp::model::{MetaObject, Resource};
use serde_json::{Map, Value, json};

use crate::config::Config;
use crate::deploy_live;

/// The Apps extension identifier (SEP-1865).
pub const UI_EXTENSION_ID: &str = "io.modelcontextprotocol/ui";

/// The one Apps resource this server serves.
pub const RECEIPT_LOG_URI: &str = "ui://broadside/receipt-log";

/// The Apps profile MIME type the view is served as.
pub const APP_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// The settings object advertised for the extension: the MIME
/// types this server can serve as Apps.
pub fn extension_settings() -> Map<String, Value> {
    let mut settings = Map::new();
    settings.insert(
        "mimeTypes".to_string(),
        json!(["text/html;profile=mcp-app"]),
    );
    settings
}

/// The resource-level `_meta` for the view: the Apps `ui`
/// object. The page is fully self-contained, so the CSP allows
/// no external origins of any kind and no host permissions are
/// requested.
pub fn resource_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert(
        "ui".to_string(),
        json!({
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": [],
            },
            "permissions": {},
        }),
    );
    meta
}

/// The tool-level `_meta` linking a tool to its App resource.
pub fn tool_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert("ui".to_string(), json!({"resourceUri": RECEIPT_LOG_URI}));
    meta
}

/// The receipt-log view as a listable resource.
pub fn receipt_log_resource() -> Resource {
    let mut resource = Resource::new(RECEIPT_LOG_URI, "receipt-log");
    resource.title = Some("Deploy receipt log + status".to_string());
    resource.description = Some(
        "Broadside's append-only receipt log (build / verify / deploy / live_check) \
         rendered as an MCP App with the current status: receipt chain state, \
         latest receipt per action, dist hash, key-record and honeypot state. \
         The same status is available as ordinary text from the broadside_status \
         tool, and the raw log as the broadside://receipts resource."
            .to_string(),
    );
    resource.mime_type = Some(APP_MIME_TYPE.to_string());
    resource.meta = Some(resource_ui_meta());
    resource
}

/// Render the view HTML from a fresh status snapshot plus the
/// chain-verified receipt log, both taken at read time. A
/// broken receipt chain is rendered as a finding (with the
/// log empty), never suppressed and never a partial page of
/// unverified history.
pub fn render_receipt_log(cfg: &Config) -> Result<String, String> {
    let status = deploy_live::status(cfg)?;
    let (receipts, receipts_error) = match cfg.receipts().read_all() {
        Ok(all) => (all, Value::Null),
        Err(e) => (Vec::new(), json!(e)),
    };
    let payload = json!({
        "status": status,
        "receipts": receipts,
        "receipts_error": receipts_error,
        "generated_by": "broadside receipt-log (MCP Apps)",
    });
    Ok(embed_payload(&payload))
}

/// Embed a JSON payload in the page. The payload rides in an
/// `application/json` script block; `<` is escaped so a receipt
/// field can never close the block early.
fn embed_payload(payload: &Value) -> String {
    let raw = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let safe = raw.replace('<', "\\u003c");
    PAGE.replace("__RECEIPT_PAYLOAD__", &safe)
}

const PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Broadside — deploy receipt log</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1rem; color: #1a1a1a; }
  h1 { font-size: 1.15rem; margin: 0 0 .25rem; }
  .sub { color: #555; font-size: .85rem; margin-bottom: .75rem; }
  .chips { display: flex; flex-wrap: wrap; gap: .4rem; margin-bottom: .9rem; }
  .chip { border: 1px solid #bbb; border-radius: 999px; padding: .15rem .6rem; font-size: .8rem; }
  table { border-collapse: collapse; width: 100%; font-size: .85rem; }
  th, td { border-bottom: 1px solid #ddd; text-align: left; padding: .3rem .45rem; vertical-align: top; }
  .r-pass { color: #146c2e; }
  .r-fail, .r-refused, .r-alert { color: #b3261e; }
  .r-drift { color: #9a6a00; }
  .empty { color: #555; font-size: .85rem; }
  .err { color: #b3261e; font-size: .85rem; }
  h2 { font-size: 1rem; margin: 1.1rem 0 .4rem; }
  code { font-size: .78rem; }
</style>
</head>
<body>
<h1>Deploy receipt log</h1>
<div class="sub" id="sub">Loading status…</div>
<div class="chips" id="chips"></div>
<h2>Latest per action</h2>
<table>
  <thead><tr><th>Action</th><th>Seq</th><th>Time</th><th>Result</th><th>Dist hash</th></tr></thead>
  <tbody id="latest"></tbody>
</table>
<h2>Receipts — append-only, hash-chained</h2>
<div id="logerr"></div>
<table>
  <thead><tr><th>Seq</th><th>Time</th><th>Action</th><th>Result</th><th>Hash</th></tr></thead>
  <tbody id="receipts"></tbody>
</table>
<script type="application/json" id="receipt-data">__RECEIPT_PAYLOAD__</script>
<script>
"use strict";
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c];
  });
}
function render(payload) {
  var status = payload.status || {};
  var receiptsInfo = status.receipts || {};
  document.getElementById("sub").textContent =
    (status.site_root || "") + " · head " + (status.site_head || "—") +
    " · target " + (status.deploy_target || "") +
    (status.target_is_production ? " (production)" : " (staging)");
  var chips = document.getElementById("chips");
  chips.innerHTML = "";
  [
    "receipts: " + (receiptsInfo.count == null ? "?" : receiptsInfo.count),
    "chain: " + (receiptsInfo.chain_ok ? "ok" : "BROKEN"),
    "dist: " + (status.dist_hash_now || "—"),
    "key record: " + (status.key_record ? (status.key_record.kid || "present") : "none"),
    "honeypot: " + (status.honeypot_manifest ? (status.honeypot_manifest.canaries + " canaries") : "none")
  ].forEach(function (text) {
    var span = document.createElement("span");
    span.className = "chip";
    span.textContent = text;
    chips.appendChild(span);
  });
  var latestBody = document.getElementById("latest");
  latestBody.innerHTML = "";
  var latest = status.latest || {};
  Object.keys(latest).sort().forEach(function (action) {
    var r = latest[action];
    var tr = document.createElement("tr");
    if (!r) {
      tr.innerHTML = "<td>" + esc(action) + "</td><td colspan=\"4\" class=\"empty\">no receipt</td>";
    } else {
      tr.innerHTML =
        "<td>" + esc(action) + "</td><td>" + esc(r.seq) + "</td><td>" + esc(r.ts) + "</td>" +
        '<td class="r-' + esc(r.result) + '">' + esc(r.result) + "</td><td><code>" +
        esc(r.dist_hash || "") + "</code></td>";
    }
    latestBody.appendChild(tr);
  });
  var errBox = document.getElementById("logerr");
  if (payload.receipts_error) {
    errBox.innerHTML = '<div class="err">Receipt chain: ' + esc(payload.receipts_error) + "</div>";
  } else {
    errBox.innerHTML = "";
  }
  var body = document.getElementById("receipts");
  body.innerHTML = "";
  var receipts = payload.receipts || [];
  if (!receipts.length && !payload.receipts_error) {
    var tr0 = document.createElement("tr");
    tr0.innerHTML = '<td colspan="5" class="empty">No receipts yet.</td>';
    body.appendChild(tr0);
  }
  receipts.slice().reverse().forEach(function (r) {
    var tr = document.createElement("tr");
    tr.innerHTML =
      "<td>" + esc(r.seq) + "</td><td>" + esc(r.ts) + "</td><td>" + esc(r.action) + "</td>" +
      '<td class="r-' + esc(r.result) + '">' + esc(r.result) + "</td><td><code>" +
      esc(r.hash || "") + "</code></td>";
    body.appendChild(tr);
  });
}
var initial = JSON.parse(document.getElementById("receipt-data").textContent);
render(initial);
// MCP Apps bridge (SEP-1865): when a host renders this page, it
// answers ui/initialize over postMessage; the app may then ask
// the host to call broadside_status and push the fresh result
// back as ui/notifications/tool-result. If no host answers, the
// embedded snapshot above stands — degradation is the default.
(function () {
  if (window.parent === window) return;
  var nextId = 1;
  var pending = {};
  window.addEventListener("message", function (ev) {
    var msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id != null && pending[msg.id]) {
      var done = pending[msg.id];
      delete pending[msg.id];
      done(msg.result);
    } else if (msg.method === "ui/notifications/tool-result") {
      var content = (msg.params && msg.params.content) || [];
      for (var i = 0; i < content.length; i++) {
        if (content[i].type === "text") {
          try {
            render({status: JSON.parse(content[i].text), receipts: initial.receipts, receipts_error: initial.receipts_error});
          } catch (e) { /* keep the embedded snapshot */ }
        }
      }
    }
  });
  function send(method, params) {
    return new Promise(function (resolve) {
      var id = nextId++;
      pending[id] = resolve;
      window.parent.postMessage({jsonrpc: "2.0", id: id, method: method, params: params}, "*");
    });
  }
  send("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: {name: "broadside-receipt-log", version: "1"},
    appCapabilities: {}
  }).then(function () {
    return send("tools/call", {name: "broadside_status", arguments: {}});
  }).then(function (result) {
    var content = (result && result.content) || [];
    for (var i = 0; i < content.length; i++) {
      if (content[i].type === "text") {
        try {
          render({status: JSON.parse(content[i].text), receipts: initial.receipts, receipts_error: initial.receipts_error});
        } catch (e) { /* keep the embedded snapshot */ }
      }
    }
  }).catch(function () { /* embedded snapshot stands */ });
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_cannot_close_the_script_block() {
        let payload = json!({"x": "</script><script>alert(1)</script>"});
        let page = embed_payload(&payload);
        // The only literal closing script tags are the template's own two.
        assert_eq!(page.matches("</script>").count(), 2);
        assert!(page.contains("\\u003c/script>"));
    }

    #[test]
    fn receipt_log_resource_carries_the_apps_shape() {
        let resource = receipt_log_resource();
        assert_eq!(resource.uri, RECEIPT_LOG_URI);
        assert_eq!(resource.mime_type.as_deref(), Some(APP_MIME_TYPE));
        let meta = resource.meta.expect("resource _meta");
        let ui = meta.get("ui").expect("ui object");
        assert_eq!(ui["csp"]["connectDomains"], json!([]));
        assert_eq!(ui["csp"]["resourceDomains"], json!([]));
        assert_eq!(ui["csp"]["frameDomains"], json!([]));
        assert_eq!(ui["csp"]["baseUriDomains"], json!([]));
        assert_eq!(ui["permissions"], json!({}));
    }

    #[test]
    fn extension_settings_name_the_apps_mime_type() {
        let settings = extension_settings();
        assert_eq!(settings["mimeTypes"], json!([APP_MIME_TYPE]));
    }
}
