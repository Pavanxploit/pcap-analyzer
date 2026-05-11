const state = {
  file: null,
  report: null,
};

const $ = (selector) => document.querySelector(selector);

const els = {
  form: $("#uploadForm"),
  input: $("#captureInput"),
  dropZone: $("#dropZone"),
  fileLabel: $("#fileLabel"),
  fileMeta: $("#fileMeta"),
  status: $("#statusText"),
  analyzeBtn: $("#analyzeBtn"),
  sampleBtn: $("#sampleBtn"),
  exportJsonBtn: $("#exportJsonBtn"),
  exportHtmlBtn: $("#exportHtmlBtn"),
  scoreRing: $("#scoreRing"),
  scoreValue: $("#scoreValue"),
  scoreLabel: $("#scoreLabel"),
  summaryText: $("#summaryText"),
  packetCount: $("#packetCount"),
  byteCount: $("#byteCount"),
  durationValue: $("#durationValue"),
  protocolTotal: $("#protocolTotal"),
  protocolBars: $("#protocolBars"),
  networkMeta: $("#networkMeta"),
  networkCanvas: $("#networkCanvas"),
  basisCount: $("#basisCount"),
  basisList: $("#basisList"),
  alertCount: $("#alertCount"),
  alertsList: $("#alertsList"),
  importantCount: $("#importantCount"),
  importantPackets: $("#importantPackets"),
  dnsCount: $("#dnsCount"),
  dnsList: $("#dnsList"),
  webCount: $("#webCount"),
  webList: $("#webList"),
  flowCount: $("#flowCount"),
  flowFilter: $("#flowFilter"),
  flowsBody: $("#flowsBody"),
  packetTableCount: $("#packetTableCount"),
  packetFilter: $("#packetFilter"),
  packetsBody: $("#packetsBody"),
};

els.input.addEventListener("change", () => {
  const [file] = els.input.files;
  setFile(file || null);
});

els.dropZone.addEventListener("dragover", (event) => {
  event.preventDefault();
  els.dropZone.classList.add("dragging");
});

els.dropZone.addEventListener("dragleave", () => {
  els.dropZone.classList.remove("dragging");
});

els.dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  els.dropZone.classList.remove("dragging");
  const [file] = event.dataTransfer.files;
  if (file) {
    setFile(file);
  }
});

els.form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!state.file) {
    setStatus("Choose a PCAP or PCAPNG file first.", true);
    return;
  }
  await analyzeFile(state.file);
});

els.sampleBtn.addEventListener("click", async () => {
  setStatus("Loading sample capture...");
  try {
    const response = await fetch("/samples/suspicious_dns_http.pcap");
    if (!response.ok) {
      throw new Error("Sample capture is not available yet.");
    }
    const blob = await response.blob();
    const file = new File([blob], "suspicious_dns_http.pcap", { type: "application/octet-stream" });
    setFile(file);
    await analyzeFile(file);
  } catch (error) {
    setStatus(error.message, true);
  }
});

els.exportJsonBtn.addEventListener("click", () => {
  if (!state.report) return;
  download("pcap-analysis-report.json", JSON.stringify(state.report, null, 2), "application/json");
});

els.exportHtmlBtn.addEventListener("click", () => {
  if (!state.report) return;
  download("pcap-analysis-report.html", buildHtmlReport(state.report), "text/html");
});

els.flowFilter.addEventListener("input", () => renderFlows());
els.packetFilter.addEventListener("input", () => renderPackets());
window.addEventListener("resize", () => drawNetwork());

function setFile(file) {
  state.file = file;
  if (!file) {
    els.fileLabel.textContent = "Drop a PCAP/PCAPNG file or choose one";
    els.fileMeta.textContent = "Maximum upload: 150 MB. Processing happens on your local server.";
    return;
  }
  els.fileLabel.textContent = file.name;
  els.fileMeta.textContent = `${formatBytes(file.size)} selected`;
  setStatus("Ready to analyze.");
}

async function analyzeFile(file) {
  const formData = new FormData();
  formData.append("capture", file, file.name);
  setBusy(true);
  setStatus("Parsing packets and running detections...");
  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      body: formData,
    });
    const payload = await response.json();
    if (!response.ok || payload.error) {
      throw new Error(payload.error || `Server returned ${response.status}`);
    }
    state.report = payload;
    renderReport();
    setStatus("Analysis complete.");
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    setBusy(false);
  }
}

function setBusy(isBusy) {
  els.analyzeBtn.disabled = isBusy;
  els.sampleBtn.disabled = isBusy;
  els.analyzeBtn.textContent = isBusy ? "Analyzing..." : "Analyze capture";
}

function setStatus(message, isError = false) {
  els.status.textContent = message;
  els.status.style.color = isError ? "var(--red)" : "var(--muted)";
}

function renderReport() {
  const report = state.report;
  const summary = report.summary;
  const executive = report.executive_summary;
  const score = summary.risk_score || 0;

  els.exportJsonBtn.disabled = false;
  els.exportHtmlBtn.disabled = false;
  els.scoreRing.style.setProperty("--score-pct", `${score}%`);
  els.scoreRing.style.setProperty("--ring-color", scoreColor(score));
  els.scoreValue.textContent = score;
  els.scoreLabel.textContent = summary.risk_level;
  els.summaryText.textContent = `${executive.headline} ${executive.capture_scope}`;
  els.packetCount.textContent = formatNumber(summary.total_packets);
  els.byteCount.textContent = formatBytes(summary.total_bytes);
  els.durationValue.textContent = `${Number(summary.duration_seconds || 0).toFixed(2)}s`;
  renderProtocols();
  renderBasis();
  renderAlerts();
  renderImportantPackets();
  renderIntel();
  renderFlows();
  renderPackets();
  drawNetwork();
}

function renderProtocols() {
  const protocols = {
    ...(state.report.summary.protocols || {}),
    ...(state.report.summary.application_protocols || {}),
  };
  const entries = Object.entries(protocols).sort((a, b) => b[1] - a[1]).slice(0, 12);
  const total = entries.reduce((sum, [, count]) => sum + count, 0);
  els.protocolTotal.textContent = total ? `${formatNumber(total)} observations` : "No data";
  if (!entries.length) {
    els.protocolBars.className = "bars empty";
    els.protocolBars.textContent = "No protocols decoded.";
    return;
  }
  els.protocolBars.className = "bars";
  const max = Math.max(...entries.map(([, count]) => count));
  els.protocolBars.innerHTML = entries
    .map(([name, count]) => {
      const width = Math.max(4, Math.round((count / max) * 100));
      return `
        <div class="bar-row">
          <strong>${escapeHtml(name)}</strong>
          <span class="bar-track"><span class="bar-fill" style="width:${width}%"></span></span>
          <span>${formatNumber(count)}</span>
        </div>`;
    })
    .join("");
}

function renderBasis() {
  const basis = state.report.detection_basis || [];
  const categories = new Set((state.report.alerts || []).map((alert) => alert.category));
  els.basisCount.textContent = `${basis.length} rule families`;
  if (!basis.length) {
    els.basisList.className = "basis-grid empty";
    els.basisList.textContent = "No detection basis returned.";
    return;
  }
  els.basisList.className = "basis-grid";
  els.basisList.innerHTML = basis
    .map((rule) => {
      const active = categories.has(rule.category);
      return `
        <article class="basis-card ${active ? "active" : ""}">
          <div>
            <strong>${escapeHtml(rule.name)}</strong>
            <span>${active ? "Triggered" : "Available"}</span>
          </div>
          <p>${escapeHtml(rule.logic)}</p>
          <small>${escapeHtml(rule.scoring)}</small>
        </article>`;
    })
    .join("");
}

function renderAlerts() {
  const alerts = state.report.alerts || [];
  els.alertCount.textContent = `${alerts.length} alert${alerts.length === 1 ? "" : "s"}`;
  if (!alerts.length) {
    els.alertsList.className = "alert-list empty";
    els.alertsList.textContent = "No built-in rule alerts fired.";
    return;
  }
  els.alertsList.className = "alert-list";
  els.alertsList.innerHTML = alerts
    .map((alert) => {
      const endpoints = [alert.src_ip, alert.dst_ip].filter(Boolean).join(" -> ");
      return `
        <article class="alert-item ${escapeHtml(alert.severity)}">
          <div class="alert-title">
            <span>${escapeHtml(alert.title)}</span>
            <span class="pill ${escapeHtml(alert.severity)}">${escapeHtml(alert.severity)}</span>
          </div>
          <p>${escapeHtml(alert.description)}</p>
          <p class="alert-reason">${escapeHtml(alert.reason || "")}</p>
          ${renderEvidence(alert.evidence)}
          <div class="alert-meta">${escapeHtml([endpoints, alert.mitre].filter(Boolean).join(" | "))}</div>
        </article>`;
    })
    .join("");
}

function renderEvidence(evidence = {}) {
  const entries = Object.entries(evidence)
    .filter(([, value]) => value !== undefined && value !== null && String(value).length)
    .slice(0, 4);
  if (!entries.length) return "";
  return `
    <div class="evidence-list">
      ${entries
        .map(([key, value]) => `<span>${escapeHtml(labelize(key))}: ${escapeHtml(formatEvidenceValue(value))}</span>`)
        .join("")}
    </div>`;
}

function renderImportantPackets() {
  const packets = (state.report.packets || []).filter((packet) => packet.highlights?.length);
  els.importantCount.textContent = `${packets.length} highlighted`;
  if (!packets.length) {
    els.importantPackets.className = "compact-list empty";
    els.importantPackets.textContent = "No packet highlights yet.";
    return;
  }
  els.importantPackets.className = "compact-list";
  els.importantPackets.innerHTML = packets
    .slice(0, 40)
    .map((packet) => {
      const top = packet.highlights[0];
      return `
        <div class="compact-row packet-highlight ${escapeHtml(top.severity)}">
          <strong>#${packet.number} ${escapeHtml(top.title)}</strong>
          <span>${escapeHtml(packet.src)} -> ${escapeHtml(packet.dst)} | ${escapeHtml(packet.protocol)} | ${escapeHtml(top.why)}</span>
        </div>`;
    })
    .join("");
}

function renderIntel() {
  const dnsQueries = state.report.dns?.queries || [];
  els.dnsCount.textContent = `${dnsQueries.length} quer${dnsQueries.length === 1 ? "y" : "ies"}`;
  if (!dnsQueries.length) {
    els.dnsList.className = "compact-list empty";
    els.dnsList.textContent = "No DNS records.";
  } else {
    els.dnsList.className = "compact-list";
    els.dnsList.innerHTML = dnsQueries
      .slice(0, 30)
      .map(
        (row) => `
          <div class="compact-row">
            <strong>${escapeHtml(row.name)}</strong>
            <span>${escapeHtml(row.type)} | ${escapeHtml(row.src_ip || "-")} -> ${escapeHtml(row.dst_ip || "-")} | rcode ${escapeHtml(String(row.rcode ?? "-"))}</span>
          </div>`
      )
      .join("");
  }

  const webRows = [
    ...(state.report.http || []).map((row) => ({
      title: row.type === "request" ? `${row.method || "HTTP"} ${row.host || ""}${row.path || ""}` : `HTTP ${row.status_code || ""}`,
      meta: `${row.src_ip || "-"} -> ${row.dst_ip || "-"}${row.user_agent ? ` | ${row.user_agent}` : ""}`,
    })),
    ...(state.report.tls || []).map((row) => ({
      title: `TLS SNI: ${row.sni || "missing"}`,
      meta: `${row.src_ip || "-"} -> ${row.dst_ip || "-"} | ${row.record_version || "TLS"}`,
    })),
  ];
  els.webCount.textContent = `${webRows.length} session${webRows.length === 1 ? "" : "s"}`;
  if (!webRows.length) {
    els.webList.className = "compact-list empty";
    els.webList.textContent = "No web application data.";
  } else {
    els.webList.className = "compact-list";
    els.webList.innerHTML = webRows
      .slice(0, 30)
      .map(
        (row) => `
          <div class="compact-row">
            <strong>${escapeHtml(row.title)}</strong>
            <span>${escapeHtml(row.meta)}</span>
          </div>`
      )
      .join("");
  }
}

function renderFlows() {
  const flows = state.report?.flows || [];
  const query = els.flowFilter.value.trim().toLowerCase();
  const filtered = query
    ? flows.filter((flow) => JSON.stringify(flow).toLowerCase().includes(query))
    : flows;
  els.flowCount.textContent = `${flows.length} flow${flows.length === 1 ? "" : "s"}`;
  if (!filtered.length) {
    els.flowsBody.innerHTML = `<tr><td colspan="6">No matching flows.</td></tr>`;
    return;
  }
  els.flowsBody.innerHTML = filtered
    .slice(0, 100)
    .map(
      (flow) => `
        <tr>
          <td>${escapeHtml(flow.initiator)}</td>
          <td>${escapeHtml(flow.responder)}</td>
          <td>${escapeHtml(flow.transport)}</td>
          <td>${formatNumber(flow.packets)}</td>
          <td>${formatBytes(flow.bytes)}</td>
          <td>${escapeHtml((flow.application_protocols || []).join(", ") || "-")}</td>
        </tr>`
    )
    .join("");
}

function renderPackets() {
  const packets = state.report?.packets || [];
  const query = els.packetFilter.value.trim().toLowerCase();
  const filtered = query
    ? packets.filter((packet) => JSON.stringify(packet).toLowerCase().includes(query))
    : packets;
  els.packetTableCount.textContent = `${packets.length} packet rows`;
  if (!filtered.length) {
    els.packetsBody.innerHTML = `<tr><td colspan="8">No matching packets.</td></tr>`;
    return;
  }
  els.packetsBody.innerHTML = filtered
    .slice(0, 500)
    .map(
      (packet) => `
        <tr class="${packet.severity ? `packet-row ${escapeHtml(packet.severity)}` : ""}">
          <td>${packet.number}</td>
          <td>${packet.time_delta === null ? "-" : Number(packet.time_delta).toFixed(6)}</td>
          <td>${escapeHtml(packet.src)}</td>
          <td>${escapeHtml(packet.dst)}</td>
          <td>${escapeHtml(packet.protocol)}</td>
          <td>${formatBytes(packet.length)}</td>
          <td>${renderPacketWhy(packet)}</td>
          <td>${escapeHtml(packet.info || "")}</td>
        </tr>`
    )
    .join("");
}

function renderPacketWhy(packet) {
  if (!packet.highlights?.length) return "-";
  return packet.highlights
    .slice(0, 2)
    .map((item) => `<span class="mini-pill ${escapeHtml(item.severity)}">${escapeHtml(item.title)}</span>`)
    .join("");
}

function drawNetwork() {
  const report = state.report;
  const canvas = els.networkCanvas;
  const context = canvas.getContext("2d");
  const rect = canvas.getBoundingClientRect();
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.max(320, Math.floor(rect.width * ratio));
  canvas.height = Math.max(240, Math.floor(rect.height * ratio));
  context.setTransform(ratio, 0, 0, ratio, 0, 0);
  const width = rect.width;
  const height = rect.height;

  context.clearRect(0, 0, width, height);
  context.fillStyle = "#071015";
  context.fillRect(0, 0, width, height);

  if (!report || !report.hosts?.length) {
    context.fillStyle = "#91a5ad";
    context.font = "14px system-ui";
    context.fillText("Upload a capture to draw host relationships.", 22, 34);
    return;
  }

  const hosts = report.hosts.slice(0, 20);
  const flows = report.flows.slice(0, 50);
  const nodes = new Map();
  const centerX = width / 2;
  const centerY = height / 2;
  const radius = Math.max(80, Math.min(width, height) * 0.36);

  hosts.forEach((host, index) => {
    const angle = (Math.PI * 2 * index) / hosts.length - Math.PI / 2;
    nodes.set(host.ip, {
      ...host,
      x: centerX + Math.cos(angle) * radius,
      y: centerY + Math.sin(angle) * radius,
    });
  });

  const maxBytes = Math.max(1, ...flows.map((flow) => flow.bytes || 0));
  flows.forEach((flow) => {
    const sourceIp = String(flow.initiator).split(":")[0];
    const destIp = String(flow.responder).split(":")[0];
    const source = nodes.get(sourceIp);
    const dest = nodes.get(destIp);
    if (!source || !dest) return;
    context.strokeStyle = "rgba(96, 165, 250, 0.28)";
    context.lineWidth = 1 + (flow.bytes / maxBytes) * 5;
    context.beginPath();
    context.moveTo(source.x, source.y);
    context.lineTo(dest.x, dest.y);
    context.stroke();
  });

  nodes.forEach((node) => {
    const isPublic = node.scope === "Public";
    context.beginPath();
    context.fillStyle = isPublic ? "#ff9f43" : "#35d0ba";
    context.strokeStyle = "#081015";
    context.lineWidth = 3;
    context.arc(node.x, node.y, isPublic ? 8 : 10, 0, Math.PI * 2);
    context.fill();
    context.stroke();
    context.fillStyle = "#eef6f8";
    context.font = "12px system-ui";
    context.textAlign = "center";
    context.fillText(node.ip, node.x, node.y + 25);
  });

  els.networkMeta.textContent = `${hosts.length} hosts, ${flows.length} flows`;
}

function buildHtmlReport(report) {
  const alerts = report.alerts
    .map((alert) => `<li><strong>${escapeHtml(alert.severity.toUpperCase())}: ${escapeHtml(alert.title)}</strong><br>${escapeHtml(alert.description)}</li>`)
    .join("");
  const flows = report.flows
    .slice(0, 25)
    .map((flow) => `<tr><td>${escapeHtml(flow.initiator)}</td><td>${escapeHtml(flow.responder)}</td><td>${escapeHtml(flow.transport)}</td><td>${formatBytes(flow.bytes)}</td></tr>`)
    .join("");
  return `<!doctype html>
  <html><head><meta charset="utf-8"><title>PCAP Analysis Report</title>
  <style>body{font-family:Arial,sans-serif;margin:32px;color:#172026}h1{margin-bottom:0}small{color:#5b6870}li{margin:10px 0}table{border-collapse:collapse;width:100%;margin-top:16px}td,th{border:1px solid #ccd5da;padding:8px;text-align:left}</style></head>
  <body>
    <h1>PCAP Analysis Report</h1>
    <small>${escapeHtml(report.metadata.filename)} | ${escapeHtml(report.metadata.analyzed_at)}</small>
    <h2>${escapeHtml(report.executive_summary.headline)}</h2>
    <p>Risk score: <strong>${report.summary.risk_score}</strong> (${escapeHtml(report.summary.risk_level)})</p>
    <p>${escapeHtml(report.executive_summary.capture_scope)}</p>
    <h2>Alerts</h2>
    <ol>${alerts || "<li>No alerts fired.</li>"}</ol>
    <h2>Top flows</h2>
    <table><thead><tr><th>Initiator</th><th>Responder</th><th>Protocol</th><th>Bytes</th></tr></thead><tbody>${flows}</tbody></table>
  </body></html>`;
}

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function formatBytes(value = 0) {
  const units = ["B", "KB", "MB", "GB"];
  let size = Number(value || 0);
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size >= 10 || unit === 0 ? size.toFixed(0) : size.toFixed(1)} ${units[unit]}`;
}

function formatNumber(value = 0) {
  return new Intl.NumberFormat().format(value || 0);
}

function formatEvidenceValue(value) {
  if (Array.isArray(value)) {
    return value.slice(0, 8).join(", ");
  }
  if (typeof value === "object") {
    return JSON.stringify(value);
  }
  return value;
}

function labelize(value) {
  return value.replaceAll("_", " ");
}

function scoreColor(score) {
  if (score >= 75) return "var(--red)";
  if (score >= 50) return "var(--orange)";
  if (score >= 25) return "var(--yellow)";
  return "var(--green)";
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}
