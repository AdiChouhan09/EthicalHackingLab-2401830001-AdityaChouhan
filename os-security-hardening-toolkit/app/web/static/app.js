const tabs = document.querySelectorAll(".tab");
const panels = document.querySelectorAll(".panel");

tabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    tabs.forEach((t) => t.classList.remove("active"));
    panels.forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    document.getElementById(`tab-${tab.dataset.tab}`).classList.add("active");
  });
});

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function renderFindings(containerId, findings) {
  const el = document.getElementById(containerId);
  if (!findings || !findings.length) {
    el.innerHTML = `<div class="finding-card"><div class="finding-title">No findings recorded.</div></div>`;
    return;
  }
  el.innerHTML = findings.map((f) => `
    <div class="finding-card ${escapeHtml(f.severity)}">
      <div class="finding-top">
        <span class="finding-title">[${escapeHtml(f.id)}] ${escapeHtml(f.title)}</span>
        <span class="sev-pill ${escapeHtml(f.severity)}">${escapeHtml(f.severity)} · CVSS ${f.cvss_estimate ?? 0}</span>
      </div>
      <div class="finding-meta">${escapeHtml(f.description)}</div>
      <div class="finding-meta"><strong>Evidence:</strong> <code>${escapeHtml(f.evidence)}</code></div>
      <div class="finding-fix"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>
    </div>
  `).join("");
}

function renderDashboard(data) {
  document.getElementById("ethical-notice").textContent = data.ethical_notice || "";
  const risk = data.risk_summary || {};
  const counts = risk.severity_counts || {};
  const reports = data.reports || {};

  document.getElementById("kpi-score").textContent = `${risk.posture_score ?? "--"}/100`;
  document.getElementById("kpi-grade").textContent = risk.risk_grade || "--";
  document.getElementById("kpi-findings").textContent = risk.total_findings ?? "--";
  document.getElementById("kpi-crit-high").textContent =
    `Critical: ${counts.CRITICAL || 0} · High: ${counts.HIGH || 0} · Med: ${counts.MEDIUM || 0}`;

  const osM = reports.os_monitor?.metrics || {};
  document.getElementById("kpi-cpu-ram").textContent = `${osM.cpu_percent ?? "--"}% / ${osM.memory_percent ?? "--"}%`;
  document.getElementById("kpi-os").textContent = `${osM.os || "--"} (${osM.listening_ports_count ?? 0} ports)`;

  const dosM = reports.dos_eval?.metrics || {};
  const unp = dosM.unprotected || {};
  const hrd = dosM.hardened || {};
  document.getElementById("kpi-dos").textContent = `${hrd.availability_pct ?? "--"}%`;
  document.getElementById("kpi-dos-sub").textContent =
    `Unprotected: ${unp.availability_pct ?? "--"}% (${unp.dropped_overload_503 ?? 0} dropped)`;

  // Overview Hardening Roadmap
  document.getElementById("severity-summary").textContent =
    `C:${counts.CRITICAL || 0}  H:${counts.HIGH || 0}  M:${counts.MEDIUM || 0}  L:${counts.LOW || 0}  I:${counts.INFO || 0}`;
  const actions = risk.hardening_actions || [];
  document.getElementById("hardening-list").innerHTML = actions.map((a) => `
    <div class="finding-card ${escapeHtml(a.severity)}">
      <div class="finding-top">
        <span class="finding-title">#${a.priority} · ${escapeHtml(a.title)}</span>
        <span class="sev-pill ${escapeHtml(a.severity)}">${escapeHtml(a.severity)} · ${escapeHtml(a.module)}</span>
      </div>
      <div class="finding-fix"><strong>Action:</strong> ${escapeHtml(a.remediation)}</div>
    </div>
  `).join("");

  // OS Monitor
  document.getElementById("os-metrics").innerHTML = [
    ["Hostname", osM.hostname],
    ["Operating System", osM.os],
    ["CPU Usage", `${osM.cpu_percent}% (${osM.cpu_cores} cores)`],
    ["Memory Usage", `${osM.memory_percent}% of ${osM.memory_total_gb} GB`],
    ["Disk Usage", `${osM.disk_percent}%`],
    ["Uptime", `${osM.uptime_hours} hrs`],
  ].map(([k, v]) => `<div class="metric-box"><div class="label">${k}</div><div class="val">${escapeHtml(v)}</div></div>`).join("");

  const procsTbody = document.querySelector("#os-procs-table tbody");
  procsTbody.innerHTML = (osM.top_processes || []).map((p) =>
    `<tr><td>${p.pid}</td><td>${escapeHtml(p.name)}</td><td>${p.cpu_percent}%</td><td>${p.memory_percent}%</td></tr>`
  ).join("");
  renderFindings("os-findings", reports.os_monitor?.findings);

  // Privilege Escalation
  const privM = reports.priv_esc?.metrics || {};
  document.getElementById("privesc-metrics").innerHTML = [
    ["Elevated Process", privM.elevated ? "YES (Admin/Root)" : "NO (Least Privilege)"],
    ["PATH Entries Checked", privM.path_entries_checked],
    ["Insecure PATH Entries", privM.insecure_path_entries],
    ["Sensitive Files Found", privM.sensitive_files_found],
  ].map(([k, v]) => `<div class="metric-box"><div class="label">${k}</div><div class="val">${escapeHtml(v)}</div></div>`).join("");
  renderFindings("privesc-findings", reports.priv_esc?.findings);

  // DoS Comparison
  document.getElementById("dos-comparison").innerHTML = `
    <div class="metric-box">
      <div class="label">Unprotected Target</div>
      <div class="val">${unp.availability_pct ?? "--"}% Availability</div>
      <div class="finding-meta">Dropped (503): ${unp.dropped_overload_503 ?? 0} · p95: ${unp.p95_latency_ms ?? 0} ms</div>
    </div>
    <div class="metric-box">
      <div class="label">Hardened (Rate-Limited)</div>
      <div class="val" style="color: var(--ok)">${hrd.availability_pct ?? "--"}% Availability</div>
      <div class="finding-meta">Shed (429): ${hrd.rate_limited_429 ?? 0} · Dropped: ${hrd.dropped_overload_503 ?? 0} · p95: ${hrd.p95_latency_ms ?? 0} ms</div>
    </div>
  `;
  renderFindings("dos-findings", reports.dos_eval?.findings);

  // IoT & Mobile
  renderFindings("iot-findings", reports.iot_mobile?.findings);

  // Malware Triage
  const malM = reports.malware_triage?.metrics || {};
  document.getElementById("malware-metrics").innerHTML = [
    ["Sample", malM.filename],
    ["Size", `${malM.size_bytes ?? 0} bytes`],
    ["Shannon Entropy", `${malM.shannon_entropy ?? 0} bits/byte`],
    ["SHA-256", malM.sha256 ? `${malM.sha256.slice(0, 24)}...` : "--"],
  ].map(([k, v]) => `<div class="metric-box"><div class="label">${k}</div><div class="val">${escapeHtml(v)}</div></div>`).join("");
  renderFindings("malware-findings", reports.malware_triage?.findings);

  // Logs
  const logsTbody = document.querySelector("#logs-table tbody");
  logsTbody.innerHTML = (data.logs || []).map((l) =>
    `<tr><td>${escapeHtml(l.timestamp)}</td><td>${escapeHtml(l.module)}</td><td>${escapeHtml(l.level)}</td><td>${escapeHtml(l.message)}</td></tr>`
  ).join("");
}

async function loadOverview() {
  const res = await fetch("/api/overview");
  renderDashboard(await res.json());
}

async function runSingle(endpoint, payload = {}) {
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  renderDashboard(await res.json());
}

function runDos() {
  return runSingle("/api/scan/dos", {
    burst_size: Number(document.getElementById("dos-burst").value || 300),
    worker_capacity: Number(document.getElementById("dos-cap").value || 25),
    rate_limit_rps: Number(document.getElementById("dos-rps").value || 60),
  });
}

function runIotMobile() {
  return runSingle("/api/scan/iot-mobile", {
    iot_json: document.getElementById("iot-json-input").value.trim(),
    manifest_xml: document.getElementById("mobile-xml-input").value.trim(),
  });
}

function runMalware() {
  return runSingle("/api/scan/malware", {
    filename: document.getElementById("mal-filename").value.trim() || "custom_sample.py",
    content_text: document.getElementById("mal-content-input").value,
  });
}

document.getElementById("btn-scan-all").addEventListener("click", () => runSingle("/api/scan/all"));
loadOverview();
