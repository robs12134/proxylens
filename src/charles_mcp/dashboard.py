"""Embedded live Web Inspector Dashboard UI served by the ProxyLens Control Plane (http://127.0.0.1:8889/)."""

from __future__ import annotations


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ProxyLens — Live HTTP/HTTPS Inspector</title>
  <style>
    :root {
      --bg: #090d16;
      --surface: #111827;
      --surface-2: #161f32;
      --border: #1f2b42;
      --text: #e5ecf6;
      --muted: #8b9bb4;
      --accent: #6366f1;
      --cyan: #22d3ee;
      --green: #10b981;
      --amber: #f59e0b;
      --rose: #f43f5e;
      --purple: #a855f7;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      height: 100vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      font-size: 13px;
    }
    header {
      height: 52px;
      background: linear-gradient(90deg, #0d1424 0%, #111a2e 100%);
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 18px;
      flex-shrink: 0;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      font-size: 15px;
      letter-spacing: -0.02em;
    }
    .logo {
      width: 26px;
      height: 26px;
      border-radius: 7px;
      background: linear-gradient(135deg, #6366f1, #22d3ee);
      display: flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 0 16px rgba(99, 102, 241, 0.45);
      font-size: 13px;
      color: #fff;
    }
    .brand span.lens { color: var(--cyan); }
    .badge-live {
      font-size: 11px;
      font-weight: 600;
      padding: 3px 9px;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.14);
      color: #34d399;
      border: 1px solid rgba(16, 185, 129, 0.32);
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: #10b981; box-shadow: 0 0 8px #10b981; }
    .header-meta {
      display: flex;
      align-items: center;
      gap: 12px;
      color: var(--muted);
      font-size: 12px;
    }
    .chip {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 4px 10px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      color: var(--text);
      font-size: 11.5px;
    }
    .stats-bar {
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 10px;
      padding: 12px 18px;
      background: #0c1220;
      border-bottom: 1px solid var(--border);
      flex-shrink: 0;
    }
    .stat-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 10px 14px;
    }
    .stat-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
    .stat-val { font-size: 20px; font-weight: 700; margin-top: 4px; letter-spacing: -0.02em; }
    .stat-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
    .workspace {
      display: grid;
      grid-template-columns: 230px 1fr 460px;
      flex: 1;
      min-height: 0;
    }
    .sidebar {
      background: #0b101d;
      border-right: 1px solid var(--border);
      padding: 12px;
      overflow-y: auto;
    }
    .section-title {
      font-size: 10.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--muted);
      margin: 10px 0 8px;
    }
    .section-title:first-child { margin-top: 2px; }
    .host-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 6px 8px;
      border-radius: 6px;
      cursor: pointer;
      color: #cbd5e1;
      font-size: 12px;
      margin-bottom: 2px;
    }
    .host-item:hover, .host-item.active { background: rgba(99, 102, 241, 0.16); color: #fff; }
    .host-count {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 1px 7px;
      font-size: 10.5px;
      color: var(--muted);
    }
    .rule-pill {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 6px 9px;
      border-radius: 6px;
      background: var(--surface);
      border: 1px solid var(--border);
      margin-bottom: 6px;
      font-size: 11.5px;
    }
    .rule-tag {
      font-size: 10px;
      font-weight: 700;
      padding: 2px 6px;
      border-radius: 4px;
      text-transform: uppercase;
    }
    .tag-ssl { background: rgba(34, 211, 238, 0.15); color: #22d3ee; }
    .tag-mock { background: rgba(168, 85, 247, 0.18); color: #c084fc; }
    .tag-rw { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
    .tag-thr { background: rgba(244, 63, 94, 0.18); color: #fb7185; }
    .tag-pass { background: rgba(148, 163, 184, 0.14); color: #94a3b8; }
    .table-pane {
      display: flex;
      flex-direction: column;
      min-width: 0;
      border-right: 1px solid var(--border);
    }
    .toolbar {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      background: #0d1322;
    }
    .search {
      flex: 1;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 6px 10px;
      border-radius: 6px;
      font-size: 12.5px;
      outline: none;
    }
    .search:focus { border-color: var(--accent); }
    .flow-table-wrap { flex: 1; overflow-y: auto; }
    table { width: 100%; border-collapse: collapse; }
    thead th {
      position: sticky;
      top: 0;
      background: #0f1628;
      color: var(--muted);
      font-size: 11px;
      font-weight: 600;
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
      z-index: 2;
    }
    tbody tr {
      border-bottom: 1px solid rgba(31, 43, 66, 0.65);
      cursor: pointer;
    }
    tbody tr:hover { background: rgba(99, 102, 241, 0.08); }
    tbody tr.selected { background: rgba(99, 102, 241, 0.18); }
    tbody td {
      padding: 7px 10px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      max-width: 280px;
      font-size: 12px;
    }
    .method {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-weight: 700;
      font-size: 11px;
      padding: 2px 6px;
      border-radius: 4px;
    }
    .m-GET { background: rgba(16, 185, 129, 0.15); color: #34d399; }
    .m-POST { background: rgba(99, 102, 241, 0.2); color: #818cf8; }
    .m-PUT, .m-PATCH { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
    .m-DELETE { background: rgba(244, 63, 94, 0.18); color: #fb7185; }
    .m-CONNECT { background: rgba(148, 163, 184, 0.16); color: #94a3b8; }
    .m-MQTT, .m-MQTTS { background: rgba(168, 85, 247, 0.22); color: #d8b4fe; }
    .m-REDIS { background: rgba(239, 68, 68, 0.22); color: #fca5a5; }
    .m-COAP, .m-UDP { background: rgba(20, 184, 166, 0.2); color: #5eead4; }
    .m-DNS { background: rgba(56, 189, 248, 0.2); color: #7dd3fc; }
    .m-TCP, .m-STOMP { background: rgba(99, 102, 241, 0.2); color: #a5b4fc; }
    .st-2xx { color: #34d399; font-weight: 700; }
    .st-3xx { color: #38bdf8; font-weight: 700; }
    .st-4xx { color: #fbbf24; font-weight: 700; }
    .st-5xx { color: #fb7185; font-weight: 700; }
    .inspector {
      display: flex;
      flex-direction: column;
      background: #0b101d;
      min-width: 0;
    }
    .insp-header {
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      background: #0e1526;
    }
    .insp-url {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px;
      color: var(--cyan);
      word-break: break-all;
      margin-top: 4px;
    }
    .tabs {
      display: flex;
      gap: 4px;
      padding: 8px 12px 0;
      border-bottom: 1px solid var(--border);
      background: #0d1322;
    }
    .tab {
      padding: 6px 11px;
      font-size: 12px;
      color: var(--muted);
      cursor: pointer;
      border-bottom: 2px solid transparent;
    }
    .tab.active { color: #fff; border-bottom-color: var(--cyan); font-weight: 600; }
    .insp-body {
      flex: 1;
      overflow: auto;
      padding: 12px 14px;
    }
    pre {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11.8px;
      line-height: 1.5;
      color: #dbe7f7;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .kv-grid {
      display: grid;
      grid-template-columns: 140px 1fr;
      gap: 6px 10px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
      margin-bottom: 10px;
      font-size: 12px;
    }
    .kv-k { color: var(--muted); font-family: ui-monospace, monospace; }
    .kv-v { color: var(--text); font-family: ui-monospace, monospace; word-break: break-all; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="logo">◈</div>
      <div>Proxy<span class="lens">Lens</span></div>
      <span class="badge-live"><span class="dot"></span>RECORDING LIVE</span>
    </div>
    <div class="header-meta">
      <span class="chip" id="proxyAddr">127.0.0.1:8888</span>
      <span class="chip" id="sslMode">SSL: selective</span>
      <span class="chip" id="sessionName">session</span>
    </div>
  </header>

  <section class="stats-bar">
    <div class="stat-card">
      <div class="stat-label">Captured Flows</div>
      <div class="stat-val" id="stTotal">0</div>
      <div class="stat-sub" id="stMethods">GET / POST / CONNECT</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">SSL Decrypted</div>
      <div class="stat-val" style="color:var(--cyan)" id="stSsl">0</div>
      <div class="stat-sub" id="stPass">0 passthrough tunnels</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Rules Applied</div>
      <div class="stat-val" style="color:var(--purple)" id="stMod">0</div>
      <div class="stat-sub">Map Local · Rewrite · Throttle</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Median / P95 Latency</div>
      <div class="stat-val" style="color:var(--amber)" id="stLat">0 ms</div>
      <div class="stat-sub" id="stP95">p95: 0 ms</div>
    </div>
    <div class="stat-card">
      <div class="stat-label">Captured Payload</div>
      <div class="stat-val" style="color:var(--green)" id="stBytes">0 KB</div>
      <div class="stat-sub">Filesystem grep &amp; dict ready</div>
    </div>
  </section>

  <main class="workspace">
    <aside class="sidebar">
      <div class="section-title">Structure (By Host)</div>
      <div id="hostTree"></div>
      <div class="section-title">Active Rules Pipeline</div>
      <div id="activeRules"></div>
    </aside>

    <section class="table-pane">
      <div class="toolbar">
        <input id="filterInput" class="search" placeholder="Filter by URL, host, status, or applied rule (live)..." />
        <span class="chip" id="flowCountChip">0 flows</span>
      </div>
      <div class="flow-table-wrap">
        <table>
          <thead>
            <tr>
              <th style="width:46px">#</th>
              <th style="width:74px">Method</th>
              <th style="width:56px">Status</th>
              <th>Host &amp; Path</th>
              <th style="width:140px">Pipeline</th>
              <th style="width:70px">Time</th>
            </tr>
          </thead>
          <tbody id="flowRows"></tbody>
        </table>
      </div>
    </section>

    <section class="inspector">
      <div class="insp-header">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
          <strong id="inspTitle">Select a flow to inspect</strong>
          <div style="display:flex;align-items:center;gap:6px;">
            <button id="copyCurlBtn" class="chip" style="cursor:pointer;display:none;" title="Copy request as cURL">Copy cURL</button>
            <span class="chip" id="inspStatus">—</span>
          </div>
        </div>
        <div class="insp-url" id="inspUrl">Click any request on the left to inspect headers, body, dictionary, and schema.</div>
      </div>
      <div class="tabs">
        <div class="tab active" data-tab="body">Response Body</div>
        <div class="tab" data-tab="dict">Normalized Dict</div>
        <div class="tab" data-tab="schema">Schema</div>
        <div class="tab" data-tab="headers">Headers &amp; TLS</div>
      </div>
      <div class="insp-body" id="inspContent">
        <pre>Waiting for traffic...</pre>
      </div>
    </section>
  </main>

  <script>
    let allFlows = [];
    let selectedHost = null;
    let selectedFlowId = null;
    let activeTab = "body";
    let currentDetail = null;

    function fmtBytes(b) {
      if (!b) return "0 B";
      if (b < 1024) return b + " B";
      if (b < 1048576) return (b / 1024).toFixed(1) + " KB";
      return (b / 1048576).toFixed(2) + " MB";
    }

    function ruleBadge(r) {
      if (r.startsWith("map_local")) return '<span class="rule-tag tag-mock">Map Local</span>';
      if (r.startsWith("map_remote")) return '<span class="rule-tag tag-mock">Map Remote</span>';
      if (r.startsWith("rewrite")) return '<span class="rule-tag tag-rw">Rewrite</span>';
      if (r.startsWith("throttle")) return '<span class="rule-tag tag-thr">Throttle</span>';
      if (r.startsWith("script")) return '<span class="rule-tag tag-ssl">Script</span>';
      if (r.startsWith("breakpoint")) return '<span class="rule-tag tag-rw">Breakpoint</span>';
      return '<span class="rule-tag tag-pass">' + r.split(":")[0] + '</span>';
    }

    function renderRules(rules) {
      const box = document.getElementById("activeRules");
      const items = [];
      const ssl = rules.ssl_proxying || {};
      document.getElementById("sslMode").textContent = "SSL: " + (ssl.mode || "selective") + " (" + (ssl.include || []).length + ")";
      for (const s of (ssl.include || [])) {
        items.push(`<div class="rule-pill"><span>${s.host}:${s.port || '*'}</span><span class="rule-tag tag-ssl">SSL</span></div>`);
      }
      for (const m of (rules.map_local || [])) {
        if (m.enabled !== false) {
          const target = (m.match && (m.match.host || m.match.url_pattern)) || m.name;
          items.push(`<div class="rule-pill"><span>${target}</span><span class="rule-tag tag-mock">Mock</span></div>`);
        }
      }
      for (const rw of (rules.rewrite_rules || [])) {
        if (rw.enabled !== false) {
          items.push(`<div class="rule-pill"><span>${rw.name || rw.id}</span><span class="rule-tag tag-rw">Rewrite</span></div>`);
        }
      }
      if (rules.throttle && rules.throttle.enabled) {
        const lbl = rules.throttle.preset || (rules.throttle.latency_ms + "ms");
        items.push(`<div class="rule-pill"><span>${lbl}</span><span class="rule-tag tag-thr">Throttle</span></div>`);
      }
      const pl = rules.protocol_listeners || {};
      if (pl.socks5 && pl.socks5.enabled) {
        items.push(`<div class="rule-pill"><span>SOCKS5 :${pl.socks5.port}</span><span class="rule-tag tag-ssl">SOCKS5</span></div>`);
      }
      if (pl.dns && pl.dns.enabled) {
        items.push(`<div class="rule-pill"><span>DNS :${pl.dns.port}</span><span class="rule-tag tag-ssl">DNS</span></div>`);
      }
      for (const svc of (pl.services || [])) {
        if (svc.enabled !== false) {
          items.push(`<div class="rule-pill"><span>:${svc.local_port} → ${svc.target_host}:${svc.target_port}</span><span class="rule-tag tag-mock">${svc.protocol}</span></div>`);
        }
      }
      box.innerHTML = items.length ? items.join("") : '<div style="color:var(--muted);font-size:12px;padding:4px;">No active rules</div>';
    }

    function renderTable() {
      const q = (document.getElementById("filterInput").value || "").toLowerCase();
      const filtered = allFlows.filter(f => {
        if (selectedHost && f.host !== selectedHost) return false;
        if (!q) return true;
        return (f.url || "").toLowerCase().includes(q) ||
               (f.method || "").toLowerCase().includes(q) ||
               String(f.status || "").includes(q) ||
               (f.rules_applied || []).join(" ").toLowerCase().includes(q);
      });
      document.getElementById("flowCountChip").textContent = filtered.length + " flows";
      const tbody = document.getElementById("flowRows");
      tbody.innerHTML = filtered.map(f => {
        const st = f.status || "—";
        const stCls = st >= 500 ? "st-5xx" : st >= 400 ? "st-4xx" : st >= 300 ? "st-3xx" : "st-2xx";
        const badges = (f.rules_applied || []).slice(0, 2).map(ruleBadge).join(" ") ||
          (f.ssl_intercepted ? '<span class="rule-tag tag-ssl">TLS</span>' :
           f.method === "CONNECT" ? '<span class="rule-tag tag-pass">Passthrough</span>' : "");
        const sel = f.flow_id === selectedFlowId ? "selected" : "";
        return `<tr class="${sel}" data-id="${f.flow_id}">
          <td style="color:var(--muted)">${f.seq}</td>
          <td><span class="method m-${f.method}">${f.method}</span></td>
          <td class="${stCls}">${st}</td>
          <td title="${f.url}"><strong>${f.host}</strong><span style="color:var(--muted)">${f.path || "/"}</span></td>
          <td>${badges}</td>
          <td style="color:var(--muted)">${Math.round(f.duration_ms || 0)} ms</td>
        </tr>`;
      }).join("");

      tbody.querySelectorAll("tr").forEach(tr => {
        tr.onclick = () => selectFlow(tr.dataset.id);
      });
    }

    async function selectFlow(flowId) {
      selectedFlowId = flowId;
      renderTable();
      const res = await fetch("/api/flows/" + encodeURIComponent(flowId));
      if (!res.ok) return;
      currentDetail = await res.json();
      const m = currentDetail.meta || {};
      document.getElementById("inspTitle").textContent = `${m.method || ""} · #${m.seq || ""}`;
      document.getElementById("inspStatus").textContent = `${m.status_code || "—"} · ${Math.round(m.duration_ms || 0)}ms`;
      document.getElementById("inspUrl").textContent = m.url || "";
      const curlBtn = document.getElementById("copyCurlBtn");
      if (curlBtn) {
        curlBtn.style.display = m.url && m.method !== "CONNECT" ? "inline-block" : "none";
        curlBtn.textContent = "Copy cURL";
      }
      renderInspectorTab();
    }

    function buildCurlFromDetail(detail) {
      const m = (detail && detail.meta) || {};
      const hdrs = ((detail && detail.request_headers) || {}).headers || {};
      const shQuote = s => "'" + String(s).replace(/'/g, "'\\\\''") + "'";
      const parts = ["curl", "-X", shQuote(m.method || "GET")];
      for (const [k, v] of Object.entries(hdrs)) {
        if (["host", "content-length", "connection"].includes(k.toLowerCase())) continue;
        parts.push("-H", shQuote(`${k}: ${v}`));
      }
      parts.push(shQuote(m.url || ""));
      return parts.join(" ");
    }

    const _copyCurlBtn = document.getElementById("copyCurlBtn");
    if (_copyCurlBtn) {
      _copyCurlBtn.onclick = async () => {
        if (!currentDetail) return;
        const cmd = buildCurlFromDetail(currentDetail);
        try {
          await navigator.clipboard.writeText(cmd);
          _copyCurlBtn.textContent = "Copied!";
          setTimeout(() => { _copyCurlBtn.textContent = "Copy cURL"; }, 1400);
        } catch {
          window.prompt("Copy cURL command:", cmd);
        }
      };
    }

    function renderInspectorTab() {
      const box = document.getElementById("inspContent");
      if (!currentDetail) return;
      if (activeTab === "body") {
        const preview = currentDetail.response_body_preview || {};
        box.innerHTML = `<pre>${escapeHtml(preview.content || "(empty body)")}</pre>`;
      } else if (activeTab === "dict") {
        box.innerHTML = `<pre>${escapeHtml(JSON.stringify(currentDetail.response_dict ?? null, null, 2))}</pre>`;
      } else if (activeTab === "schema") {
        box.innerHTML = `<pre>${escapeHtml(JSON.stringify(currentDetail.response_schema ?? null, null, 2))}</pre>`;
      } else {
        const m = currentDetail.meta || {};
        const rh = (currentDetail.response_headers || {}).headers || {};
        const reqh = (currentDetail.request_headers || {}).headers || {};
        let html = '<div class="kv-grid">';
        html += `<div class="kv-k">SSL Intercepted</div><div class="kv-v">${m.ssl_intercepted}</div>`;
        html += `<div class="kv-k">Rules Applied</div><div class="kv-v">${(m.rules_applied || []).join(", ") || "none"}</div>`;
        html += `<div class="kv-k">Disk Path</div><div class="kv-v">${m.flow_dir || ""}</div>`;
        html += '</div>';
        html += '<div class="section-title">Response Headers</div><pre>' + escapeHtml(JSON.stringify(rh, null, 2)) + '</pre>';
        html += '<div class="section-title">Request Headers</div><pre>' + escapeHtml(JSON.stringify(reqh, null, 2)) + '</pre>';
        box.innerHTML = html;
      }
    }

    function escapeHtml(s) {
      return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }

    async function refresh() {
      const [hRes, sRes, fRes, stRes, rRes] = await Promise.all([
        fetch("/health"),
        fetch("/api/summary"),
        fetch("/api/flows?limit=100"),
        fetch("/api/structure"),
        fetch("/rules"),
      ]);
      const health = await hRes.json();
      const summary = await sRes.json();
      const flowsData = await fRes.json();
      const struct = await stRes.json();
      const rules = await rRes.json();

      document.getElementById("proxyAddr").textContent = health.proxy_host + ":" + health.proxy_port;
      document.getElementById("sessionName").textContent = (health.session_dir || "").split("/").pop();
      document.getElementById("stTotal").textContent = summary.total_flows || 0;
      document.getElementById("stSsl").textContent = summary.ssl_intercepted_flows || 0;
      document.getElementById("stPass").textContent = (summary.ssl_passthrough_tunnels || 0) + " passthrough tunnels";
      document.getElementById("stMod").textContent = summary.rule_modified_flows || 0;
      document.getElementById("stLat").textContent = Math.round(summary.p50_duration_ms || 0) + " ms";
      document.getElementById("stP95").textContent = "p95: " + Math.round(summary.p95_duration_ms || 0) + " ms";
      document.getElementById("stBytes").textContent = fmtBytes(summary.total_response_bytes || 0);

      const hostTree = document.getElementById("hostTree");
      const allRow = `<div class="host-item ${selectedHost === null ? 'active' : ''}" data-host=""><span>All Hosts</span><span class="host-count">${summary.total_flows || 0}</span></div>`;
      const hostRows = (struct.hosts || []).map(h =>
        `<div class="host-item ${selectedHost === h.host ? 'active' : ''}" data-host="${h.host}"><span>${h.host}</span><span class="host-count">${h.count}</span></div>`
      ).join("");
      hostTree.innerHTML = allRow + hostRows;
      hostTree.querySelectorAll(".host-item").forEach(el => {
        el.onclick = () => { selectedHost = el.dataset.host || null; renderTable(); };
      });

      renderRules(rules);
      allFlows = flowsData.flows || [];
      renderTable();

      if (!selectedFlowId && allFlows.length) {
        const preferred =
          allFlows.find(f => (f.rules_applied || []).some(r => r.startsWith("map_local"))) ||
          allFlows.find(f => (f.mime || "").includes("json")) ||
          allFlows.find(f => (f.rules_applied || []).length > 0) ||
          allFlows.find(f => f.ssl_intercepted) ||
          allFlows[0];
        if (preferred) selectFlow(preferred.flow_id);
      }
    }

    document.querySelectorAll(".tab").forEach(t => {
      t.onclick = () => {
        document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
        t.classList.add("active");
        activeTab = t.dataset.tab;
        renderInspectorTab();
      };
    });
    document.getElementById("filterInput").addEventListener("input", renderTable);
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>
"""
