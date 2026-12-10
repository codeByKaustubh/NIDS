(function () {
  "use strict";

  const state = {
    activeView: "overview",
    overviewWindow: "1m",
    overviewEngineFilter: "ALL",
    trafficProtocol: "ALL",
    trafficSearch: "",
    trafficFrozen: false,
    historySource: "ALL",
    historySeverity: "ALL",
    historyStatus: "ALL",
    historySearch: "",
    isCapturing: false,
    trafficChart: null,
    protocolChart: null,
    ws: null,
    wsRetryMs: 2500,
    latestOverview: null,
  };

  function getCsrfToken() {
    const match = document.cookie.match(/(?:^|;\s*)netsentinel_csrf=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : "";
  }

  async function apiRequest(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const csrf = getCsrfToken();
      if (csrf) {
        headers.set("X-CSRF-Token", csrf);
      }
    }
    const res = await fetch(url, {
      ...options,
      method,
      headers,
      credentials: "same-origin",
    });
    if (!res.ok) {
      let detail = `Request failed (${res.status})`;
      try {
        const errBody = await res.json();
        if (errBody && errBody.detail) {
          detail = Array.isArray(errBody.detail)
            ? errBody.detail.map((d) => d.msg || String(d)).join("; ")
            : String(errBody.detail);
        }
      } catch (_) {}
      throw new Error(detail);
    }
    return res.json();
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    if (!bytes || bytes < 1024) return `${bytes || 0} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function showBanner(message, tone = "info") {
    const banner = document.getElementById("status-banner");
    const inner = document.getElementById("status-banner-inner");
    const text = document.getElementById("status-banner-text");
    text.textContent = message;
    inner.className = "px-gutter-md py-gutter-sm rounded-sm border text-body-sm flex items-center justify-between gap-gutter-sm ";
    if (tone === "error") {
      inner.className += "bg-light-error-container text-light-on-error-container border-light-tertiary";
    } else if (tone === "success") {
      inner.className += "bg-success-container text-on-success-container border-success";
    } else {
      inner.className += "bg-light-secondary-container text-light-on-secondary-container border-light-outline-variant";
    }
    banner.classList.remove("hidden");
  }

  document.getElementById("status-banner-close").addEventListener("click", () => {
    document.getElementById("status-banner").classList.add("hidden");
  });

  function severityBadge(sev) {
    const map = {
      Critical: "bg-light-tertiary-container text-light-on-tertiary-container",
      High: "bg-light-error-container text-light-on-error-container",
      Medium: "bg-warning-container text-on-warning-container",
      Low: "bg-light-secondary-container text-light-on-secondary-container",
    };
    const cls = map[sev] || map.Low;
    return `<span class="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm ${cls} font-label text-label-md">${escapeHtml(sev)}</span>`;
  }

  function sourceBadge(src) {
    if (src === "SURICATA") {
      return `<span class="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm bg-light-surface-variant dark:bg-dark-surface-variant text-light-on-surface-variant dark:text-dark-on-surface-variant border border-light-outline-variant dark:border-dark-outline-variant font-mono text-mono-sm">SURICATA</span>`;
    }
    return `<span class="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm bg-light-surface-container-low dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface border border-light-outline-variant dark:border-dark-outline-variant font-mono text-mono-sm">CUSTOM</span>`;
  }

  function formatEndpoints(a) {
    const src = a.src_port ? `${a.src_ip}:${a.src_port}` : a.src_ip;
    const dst = a.dst_port ? `${a.dst_ip}:${a.dst_port}` : a.dst_ip;
    return `${src} → ${dst}`;
  }

  // ---- Navigation ----
  function switchView(viewId) {
    state.activeView = viewId;
    document.querySelectorAll(".view-panel").forEach((el) => {
      el.classList.toggle("active", el.id === `view-${viewId}`);
    });
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      const active = btn.getAttribute("data-view") === viewId;
      if (active) {
        btn.classList.add(
          "bg-light-secondary-container",
          "text-light-on-secondary-container",
          "dark:bg-dark-secondary-container",
          "dark:text-dark-on-secondary-container"
        );
        btn.classList.remove("text-light-on-surface-variant", "dark:text-dark-on-surface-variant");
      } else {
        btn.classList.remove(
          "bg-light-secondary-container",
          "text-light-on-secondary-container",
          "dark:bg-dark-secondary-container",
          "dark:text-dark-on-secondary-container"
        );
        btn.classList.add("text-light-on-surface-variant", "dark:text-dark-on-surface-variant");
      }
    });

    if (viewId === "live-traffic") fetchTraffic();
    if (viewId === "threat-detection") fetchRules();
    if (viewId === "alert-history") fetchHistoryAlerts();
    if (viewId === "system-settings") fetchSettings();
  }

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
  });

  // ---- Charts ----
  function initCharts() {
    const trafficCtx = document.getElementById("trafficChart");
    if (trafficCtx && typeof Chart !== "undefined") {
      state.trafficChart = new Chart(trafficCtx, {
        type: "line",
        data: {
          labels: [],
          datasets: [
            {
              label: "Normal Traffic (pkt/s)",
              data: [],
              borderColor: "#0F766E",
              backgroundColor: "rgba(15, 118, 110, 0.08)",
              borderWidth: 2,
              tension: 0.25,
              fill: true,
              pointRadius: 2,
            },
            {
              label: "Flagged Anomaly Burst (pkt/s)",
              data: [],
              borderColor: "#BE123C",
              backgroundColor: "rgba(190, 18, 60, 0.08)",
              borderWidth: 2,
              tension: 0.25,
              fill: true,
              pointRadius: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          plugins: {
            legend: {
              position: "bottom",
              labels: {
                font: { family: "Geist, sans-serif", size: 12 },
                color: "#3E4947",
                usePointStyle: true,
              },
            },
          },
          scales: {
            x: {
              grid: { color: "#EBEEEF" },
              ticks: { font: { family: "Geist Mono, monospace", size: 11 }, color: "#3E4947", maxTicksLimit: 8 },
            },
            y: {
              beginAtZero: true,
              grid: { color: "#EBEEEF" },
              ticks: { font: { family: "Geist Mono, monospace", size: 11 }, color: "#3E4947" },
            },
          },
        },
      });
    }

    const protoCtx = document.getElementById("protocolChart");
    if (protoCtx && typeof Chart !== "undefined") {
      state.protocolChart = new Chart(protoCtx, {
        type: "doughnut",
        data: {
          labels: ["TCP", "UDP", "DNS", "ICMP", "Other"],
          datasets: [
            {
              data: [1, 0, 0, 0, 0],
              backgroundColor: ["#0F766E", "#466460", "#80D5CB", "#B45309", "#BDC9C6"],
              borderWidth: 1,
              borderColor: "#FFFFFF",
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          cutout: "64%",
          plugins: { legend: { display: false } },
        },
      });
    }
  }

  // ---- Render Overview ----
  function renderOverview(data) {
    state.latestOverview = data;
    const cap = data.capture;
    const kpis = data.kpis;

    // Header capture state
    state.isCapturing = Boolean(cap.is_capturing);
    const dot = document.getElementById("capture-dot");
    const statusText = document.getElementById("capture-status-text");
    const modePill = document.getElementById("capture-mode-pill");
    const toggleBtn = document.getElementById("capture-toggle-btn");
    const btnIcon = document.getElementById("capture-btn-icon");
    const btnLabel = document.getElementById("capture-btn-label");

    modePill.textContent = cap.active_mode === "live" ? "LIVE" : "SIM";
    if (state.isCapturing) {
      dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-success";
      statusText.textContent = "Capturing";
      btnIcon.textContent = "stop";
      btnLabel.textContent = "Stop Capture";
      toggleBtn.className =
        "inline-flex items-center justify-center gap-gutter-xs px-gutter-lg py-gutter-xs rounded-sm bg-light-tertiary text-light-on-tertiary hover:bg-light-tertiary-container transition-colors duration-state-change ease-state-change";
    } else {
      dot.className = "inline-block w-2.5 h-2.5 rounded-full bg-light-outline";
      statusText.textContent = "Paused";
      btnIcon.textContent = "play_arrow";
      btnLabel.textContent = "Start Capture";
      toggleBtn.className =
        "inline-flex items-center justify-center gap-gutter-xs px-gutter-lg py-gutter-xs rounded-sm bg-light-primary text-light-on-primary hover:bg-light-primary-container transition-colors duration-state-change ease-state-change";
    }

    // KPIs
    document.getElementById("last-sync-text").textContent = `Last sync: ${data.last_sync}`;
    document.getElementById("kpi-packets").textContent = kpis.total_packets.toLocaleString();
    document.getElementById("kpi-pps").textContent = `+${kpis.current_pps.toLocaleString()} pkt/s`;
    document.getElementById("kpi-volume").textContent = formatBytes(kpis.total_bytes);
    document.getElementById("kpi-active-ips").textContent = `${kpis.active_ips} Active IPs`;

    document.getElementById("kpi-alerts-total").textContent = kpis.alerts_total.toLocaleString();
    document.getElementById("nav-alert-badge").textContent = kpis.alerts_open;
    document.getElementById("kpi-critical-badge").textContent = `${kpis.by_severity.Critical || 0} Critical`;
    document.getElementById("kpi-high-badge").textContent = `${kpis.by_severity.High || 0} High`;
    document.getElementById("kpi-custom-count").textContent = `CUSTOM: ${kpis.by_source.CUSTOM || 0}`;
    document.getElementById("kpi-suricata-count").textContent = `SURICATA: ${kpis.by_source.SURICATA || 0}`;

    // Engine Health
    const healthCap = document.getElementById("health-capture-state");
    if (!cap.is_capturing) {
      healthCap.textContent = "PAUSED";
      healthCap.className = "font-mono text-mono-sm text-light-on-surface-variant tabular-nums";
    } else {
      const modeLabel = cap.active_mode === "live" ? "ACTIVE" : "SIMULATION";
      healthCap.textContent = `${modeLabel} • ${kpis.latency_ms}ms`;
      healthCap.className = "font-mono text-mono-sm text-success tabular-nums";
    }

    const suri = data.suricata;
    const healthSuri = document.getElementById("health-suricata-state");
    healthSuri.textContent = `${suri.status} • ${kpis.suricata_rules.toLocaleString()} rules`;
    healthSuri.className =
      suri.status === "TAILING"
        ? "font-mono text-mono-sm text-success tabular-nums"
        : "font-mono text-mono-sm text-light-on-surface-variant tabular-nums";
    document.getElementById("health-db-state").textContent = data.db.path;

    // Throughput Chart
    if (state.trafficChart && Array.isArray(data.throughput)) {
      state.trafficChart.data.labels = data.throughput.map((b) => b.label);
      state.trafficChart.data.datasets[0].data = data.throughput.map((b) => b.normal_pps);
      state.trafficChart.data.datasets[1].data = data.throughput.map((b) => b.anomaly_pps);
      state.trafficChart.update("none");
    }

    // Protocol Doughnut + Legend
    document.getElementById("proto-total-pkts").textContent = `${kpis.total_packets.toLocaleString()} pkts`;
    if (state.protocolChart && Array.isArray(data.protocols)) {
      const counts = data.protocols.map((p) => p.count);
      const sum = counts.reduce((a, b) => a + b, 0);
      state.protocolChart.data.datasets[0].data = sum > 0 ? counts : [1, 0, 0, 0, 0];
      state.protocolChart.update("none");

      const colors = ["#0F766E", "#466460", "#80D5CB", "#B45309", "#BDC9C6"];
      const legendEl = document.getElementById("protocol-legend");
      legendEl.innerHTML = data.protocols
        .map(
          (p, i) => `
          <div class="flex items-center justify-between gap-gutter-sm">
            <span class="inline-flex items-center gap-gutter-xs font-mono text-mono-sm text-light-on-surface dark:text-dark-on-surface">
              <span class="inline-block w-2.5 h-2.5 rounded-full" style="background:${colors[i]}"></span>
              ${escapeHtml(p.protocol)}
            </span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums">${Number(p.percent) || 0}% (${(Number(p.count) || 0).toLocaleString()})</span>
          </div>`
        )
        .join("");
    }

    renderOverviewAlertsTable(data.recent_alerts || []);
  }

  function renderOverviewAlertsTable(alerts) {
    const tbody = document.getElementById("overview-alerts-tbody");
    const filtered = alerts.filter(
      (a) => state.overviewEngineFilter === "ALL" || a.source === state.overviewEngineFilter
    );
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="px-gutter-lg py-gutter-lg text-center font-body text-body-sm text-light-on-surface-variant">No alerts matching current filter.</td></tr>`;
      return;
    }
    tbody.innerHTML = filtered
      .map(
        (a) => `
      <tr class="hover:bg-light-surface-container-low dark:hover:bg-dark-surface-container-high transition-colors duration-state-change ease-state-change">
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm tabular-nums">${escapeHtml(a.alert_code)}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums">${escapeHtml(a.time_hms)}</td>
        <td class="px-gutter-lg py-gutter-md">${severityBadge(a.severity)}</td>
        <td class="px-gutter-lg py-gutter-md">${sourceBadge(a.source)}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm tabular-nums">${escapeHtml(formatEndpoints(a))}</td>
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-light-primary dark:text-dark-primary">${escapeHtml(a.rule_id)}</td>
        <td class="px-gutter-lg py-gutter-md font-body text-body-sm">${escapeHtml(a.description)}</td>
      </tr>`
      )
      .join("");
  }

  // ---- API Fetchers ----
  async function fetchAdapters() {
    const data = await apiRequest("/api/adapters");
    const sel = document.getElementById("adapter-select");
    const current = sel.value;
    sel.innerHTML = `<option value="auto">Auto-detect active adapter</option>`;
    (data.adapters || []).forEach((a) => {
      const opt = document.createElement("option");
      opt.value = a.id;
      opt.textContent = a.label;
      sel.appendChild(opt);
    });
    if (current) sel.value = current;
  }

  async function fetchOverview() {
    const data = await apiRequest(`/api/overview?window=${encodeURIComponent(state.overviewWindow)}`);
    renderOverview(data);
  }

  async function fetchTraffic() {
    if (state.trafficFrozen) return;
    const params = new URLSearchParams({
      protocol: state.trafficProtocol,
      search: state.trafficSearch,
      limit: "100",
    });
    const data = await apiRequest(`/api/traffic?${params.toString()}`);

    const tbody = document.getElementById("traffic-tbody");
    const packets = data.packets || [];
    if (!packets.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="px-gutter-md py-gutter-lg text-center font-body text-body-sm text-light-on-surface-variant">Waiting for captured packets...</td></tr>`;
    } else {
      tbody.innerHTML = packets
        .map((p) => {
          const src = p.src_port ? `${p.src_ip}:${p.src_port}` : p.src_ip;
          const dst = p.dst_port ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip;
          const rowCls = p.flagged
            ? "bg-light-tertiary-container/15 hover:bg-light-tertiary-container/25"
            : "hover:bg-light-surface-container-low dark:hover:bg-dark-surface-container-high";
          return `
          <tr class="${rowCls} transition-colors duration-state-change">
            <td class="px-gutter-md py-gutter-xs font-mono text-mono-sm text-light-on-surface-variant tabular-nums">${escapeHtml(p.time_hms)}</td>
            <td class="px-gutter-md py-gutter-xs font-mono text-mono-sm font-medium">${escapeHtml(p.protocol)}</td>
            <td class="px-gutter-md py-gutter-xs font-mono text-mono-sm tabular-nums">${escapeHtml(src)}</td>
            <td class="px-gutter-md py-gutter-xs font-mono text-mono-sm tabular-nums">${escapeHtml(dst)}</td>
            <td class="px-gutter-md py-gutter-xs font-mono text-mono-sm tabular-nums">${Number(p.length) || 0}</td>
            <td class="px-gutter-md py-gutter-xs font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">${escapeHtml(p.info || p.flags || "-")}</td>
          </tr>`;
        })
        .join("");
    }

    const talkersEl = document.getElementById("top-talkers-list");
    const talkers = data.top_talkers || [];
    talkersEl.innerHTML = talkers.length
      ? talkers
          .map(
            (t) => `
          <div class="flex items-center justify-between gap-gutter-sm py-gutter-xs border-b border-light-outline-variant/50 last:border-b-0">
            <span class="font-mono text-mono-sm truncate">${escapeHtml(t.ip)}</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant tabular-nums">${(Number(t.packets) || 0).toLocaleString()} / ${formatBytes(Number(t.bytes) || 0)}</span>
          </div>`
          )
          .join("")
      : `<p class="font-body text-body-sm text-light-on-surface-variant">No talkers recorded yet.</p>`;
  }

  async function fetchRules() {
    const data = await apiRequest("/api/rules");
    const tbody = document.getElementById("rules-tbody");
    tbody.innerHTML = (data.custom_rules || [])
      .map(
        (r) => `
      <tr class="hover:bg-light-surface-container-low dark:hover:bg-dark-surface-container-high">
        <td class="px-gutter-lg py-gutter-md font-mono text-mono-sm text-light-primary dark:text-dark-primary font-medium">${escapeHtml(r.id)}</td>
        <td class="px-gutter-lg py-gutter-md">
          <div class="font-label text-label-md">${escapeHtml(r.name)}</div>
          <div class="font-body text-body-sm text-light-on-surface-variant">${escapeHtml(r.description)}</div>
        </td>
        <td class="px-gutter-lg py-gutter-md">
          <select data-rule-id="${escapeHtml(r.id)}" data-field="severity" class="rule-input rounded-sm border border-light-outline-variant dark:border-dark-outline-variant bg-light-surface-container-lowest dark:bg-dark-surface-container-low px-gutter-sm py-gutter-xs font-label text-label-md pr-7">
            ${["Critical", "High", "Medium", "Low"]
              .map((s) => `<option value="${s}" ${r.severity === s ? "selected" : ""}>${s}</option>`)
              .join("")}
          </select>
        </td>
        <td class="px-gutter-lg py-gutter-md">
          <input type="number" min="1" max="100000" value="${Number(r.threshold) || 1}" data-rule-id="${escapeHtml(r.id)}" data-field="threshold" class="rule-input w-20 rounded-sm border border-light-outline-variant dark:border-dark-outline-variant bg-light-surface-container-lowest dark:bg-dark-surface-container-low px-gutter-sm py-gutter-xs font-mono text-mono-sm tabular-nums">
        </td>
        <td class="px-gutter-lg py-gutter-md">
          <input type="number" min="1" max="3600" value="${Number(r.window_seconds) || 1}" data-rule-id="${escapeHtml(r.id)}" data-field="window_seconds" class="rule-input w-20 rounded-sm border border-light-outline-variant dark:border-dark-outline-variant bg-light-surface-container-lowest dark:bg-dark-surface-container-low px-gutter-sm py-gutter-xs font-mono text-mono-sm tabular-nums">
        </td>
        <td class="px-gutter-lg py-gutter-md">
          <input type="checkbox" ${r.enabled ? "checked" : ""} data-rule-id="${escapeHtml(r.id)}" data-field="enabled" class="rule-input rounded border-light-outline-variant text-light-primary focus:ring-light-primary">
        </td>
      </tr>`
      )
      .join("");

    document.querySelectorAll(".rule-input").forEach((el) => {
      el.addEventListener("change", async () => {
        const ruleId = el.getAttribute("data-rule-id");
        const field = el.getAttribute("data-field");
        let val = el.type === "checkbox" ? el.checked : el.value;
        if (field === "threshold" || field === "window_seconds") val = parseInt(val, 10);
        try {
          await apiRequest(`/api/rules/${encodeURIComponent(ruleId)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ [field]: val }),
          });
          showBanner(`Updated rule ${ruleId}`, "success");
        } catch (err) {
          showBanner(err.message, "error");
          fetchRules();
        }
      });
    });

    const suri = data.suricata || {};
    const badge = document.getElementById("suri-badge");
    badge.textContent = suri.status || "STANDBY";
    document.getElementById("suri-path-display").textContent = suri.eve_path || "--";
    document.getElementById("suri-rules-display").textContent = (suri.loaded_rules || 0).toLocaleString();
    document.getElementById("suri-events-display").textContent = (suri.events_processed || 0).toLocaleString();
  }

  async function fetchHistoryAlerts() {
    const params = new URLSearchParams({
      source: state.historySource,
      severity: state.historySeverity,
      status: state.historyStatus,
      search: state.historySearch,
      limit: "250",
    });
    document.getElementById("history-export-link").href =
      `/api/alerts/export?source=${encodeURIComponent(state.historySource)}&severity=${encodeURIComponent(state.historySeverity)}`;

    const data = await apiRequest(`/api/alerts?${params.toString()}`);
    const tbody = document.getElementById("history-alerts-tbody");
    const alerts = data.alerts || [];
    if (!alerts.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="px-gutter-lg py-gutter-lg text-center font-body text-body-sm text-light-on-surface-variant">No alerts match the selected filters.</td></tr>`;
      return;
    }
    tbody.innerHTML = alerts
      .map(
        (a) => `
      <tr class="hover:bg-light-surface-container-low dark:hover:bg-dark-surface-container-high">
        <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm tabular-nums">${escapeHtml(a.alert_code)}</td>
        <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-light-on-surface-variant tabular-nums">${escapeHtml(a.created_at)}</td>
        <td class="px-gutter-md py-gutter-sm">${severityBadge(a.severity)}</td>
        <td class="px-gutter-md py-gutter-sm">${sourceBadge(a.source)}</td>
        <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm tabular-nums">${escapeHtml(formatEndpoints(a))}</td>
        <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-light-primary dark:text-dark-primary">${escapeHtml(a.rule_id)}</td>
        <td class="px-gutter-md py-gutter-sm font-body text-body-sm">${escapeHtml(a.description)}</td>
        <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm">${escapeHtml(a.status)}</td>
        <td class="px-gutter-md py-gutter-sm text-right">
          ${
            a.status === "Open"
              ? `<button type="button" data-ack-id="${Number(a.id) || 0}" class="ack-btn px-gutter-sm py-gutter-xs rounded-sm border border-light-outline-variant font-label text-label-md hover:bg-light-surface-container-low">Acknowledge</button>`
              : `<span class="font-mono text-mono-sm text-success">Done</span>`
          }
        </td>
      </tr>`
      )
      .join("");

    document.querySelectorAll(".ack-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-ack-id");
        try {
          await apiRequest(`/api/alerts/${encodeURIComponent(id)}/ack`, { method: "POST" });
          fetchHistoryAlerts();
          fetchOverview();
        } catch (err) {
          showBanner(err.message, "error");
        }
      });
    });
  }

  async function fetchSettings() {
    const data = await apiRequest("/api/settings");
    const s = data.settings;
    document.getElementById("setting-capture-mode").value = s.capture_mode;
    document.getElementById("setting-auto-start").checked = Boolean(s.auto_start_capture);
    document.getElementById("setting-theme").value = s.theme || "light";
    document.getElementById("setting-eve-path").value = s.suricata_eve_path;
    document.getElementById("setting-suri-enabled").checked = Boolean(s.suricata_enabled);
    document.getElementById("setting-retention").value = s.retention_days;
    applyTheme(s.theme || "light");
  }

  function applyTheme(theme) {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }

  // ---- Interactive Controls ----
  document.getElementById("capture-toggle-btn").addEventListener("click", async () => {
    const adapter = document.getElementById("adapter-select").value;
    try {
      if (state.isCapturing) {
        await apiRequest("/api/capture/stop", { method: "POST" });
      } else {
        const out = await apiRequest("/api/capture/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ adapter }),
        });
        if (out.capture && out.capture.last_error) {
          showBanner(out.capture.last_error, "error");
        }
      }
      fetchOverview();
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  document.getElementById("refresh-btn").addEventListener("click", () => {
    fetchOverview();
  });

  document.querySelectorAll(".window-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.overviewWindow = btn.getAttribute("data-window");
      document.querySelectorAll(".window-btn").forEach((b) => {
        const active = b === btn;
        b.classList.toggle("bg-light-surface-container-lowest", active);
        b.classList.toggle("dark:bg-dark-surface-container", active);
        b.classList.toggle("text-light-on-surface", active);
        b.classList.toggle("text-light-on-surface-variant", !active);
      });
      fetchOverview();
    });
  });

  document.querySelectorAll(".overview-filter-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.overviewEngineFilter = chip.getAttribute("data-filter");
      document.querySelectorAll(".overview-filter-chip").forEach((c) => {
        const active = c === chip;
        c.classList.toggle("bg-light-surface-container-lowest", active);
        c.classList.toggle("dark:bg-dark-surface-container", active);
        c.classList.toggle("text-light-on-surface", active);
        c.classList.toggle("text-light-on-surface-variant", !active);
      });
      if (state.latestOverview) {
        renderOverviewAlertsTable(state.latestOverview.recent_alerts || []);
      }
    });
  });

  // Live traffic filters
  document.querySelectorAll(".traffic-proto-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      state.trafficProtocol = chip.getAttribute("data-proto");
      document.querySelectorAll(".traffic-proto-chip").forEach((c) => {
        const active = c === chip;
        c.classList.toggle("bg-light-surface-container-lowest", active);
        c.classList.toggle("dark:bg-dark-surface-container", active);
        c.classList.toggle("text-light-on-surface-variant", !active);
      });
      fetchTraffic();
    });
  });

  document.getElementById("traffic-search").addEventListener("input", (e) => {
    state.trafficSearch = e.target.value;
    fetchTraffic();
  });

  document.getElementById("traffic-pause-btn").addEventListener("click", () => {
    state.trafficFrozen = !state.trafficFrozen;
    document.getElementById("traffic-pause-label").textContent = state.trafficFrozen ? "Resume View" : "Freeze View";
    if (!state.trafficFrozen) fetchTraffic();
  });

  // Threat simulation buttons
  document.querySelectorAll(".sim-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scenario = btn.getAttribute("data-scenario");
      try {
        const data = await apiRequest(`/api/simulate/${encodeURIComponent(scenario)}`, { method: "POST" });
        showBanner(`Executed "${scenario}" simulation (${data.alerts_triggered} alert(s) triggered).`, "success");
        setTimeout(fetchOverview, 350);
      } catch (err) {
        showBanner(err.message, "error");
      }
    });
  });

  // Alert history controls
  ["history-source", "history-severity", "history-status"].forEach((id) => {
    document.getElementById(id).addEventListener("change", (e) => {
      if (id === "history-source") state.historySource = e.target.value;
      if (id === "history-severity") state.historySeverity = e.target.value;
      if (id === "history-status") state.historyStatus = e.target.value;
      fetchHistoryAlerts();
    });
  });

  document.getElementById("history-search").addEventListener("input", (e) => {
    state.historySearch = e.target.value;
    fetchHistoryAlerts();
  });

  document.getElementById("ack-all-btn").addEventListener("click", async () => {
    try {
      await apiRequest("/api/alerts/ack-all", { method: "POST" });
      fetchHistoryAlerts();
      fetchOverview();
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  // Settings form
  document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      capture_mode: document.getElementById("setting-capture-mode").value,
      auto_start_capture: document.getElementById("setting-auto-start").checked,
      theme: document.getElementById("setting-theme").value,
      suricata_eve_path: document.getElementById("setting-eve-path").value,
      suricata_enabled: document.getElementById("setting-suri-enabled").checked,
      retention_days: parseInt(document.getElementById("setting-retention").value, 10) || 30,
    };
    try {
      await apiRequest("/api/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      applyTheme(payload.theme);
      showBanner("Settings saved.", "success");
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  document.getElementById("purge-alerts-btn").addEventListener("click", async () => {
    try {
      const data = await apiRequest("/api/settings/purge", { method: "POST" });
      showBanner(`Purged ${data.purged} expired alert(s).`, "info");
      fetchOverview();
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  document.getElementById("clear-alerts-btn").addEventListener("click", async () => {
    try {
      const data = await apiRequest("/api/alerts", { method: "DELETE" });
      showBanner(`Cleared ${data.deleted} stored alert(s).`, "info");
      fetchOverview();
    } catch (err) {
      showBanner(err.message, "error");
    }
  });

  // ---- WebSocket Live Telemetry ----
  function connectWebSocket() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/telemetry`);
    state.ws = ws;

    ws.onopen = () => {
      state.wsRetryMs = 2500;
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "telemetry" && msg.overview) {
          if (state.overviewWindow === "1m") {
            renderOverview(msg.overview);
          } else {
            fetchOverview();
          }
          if (state.activeView === "live-traffic") fetchTraffic();
        } else if (msg.type === "alert") {
          fetchOverview();
          if (state.activeView === "alert-history") fetchHistoryAlerts();
        }
      } catch (_) {}
    };

    ws.onclose = () => {
      const delay = state.wsRetryMs;
      state.wsRetryMs = Math.min(state.wsRetryMs * 2, 30000);
      setTimeout(connectWebSocket, delay);
    };
  }

  // ---- Boot ----
  async function boot() {
    initCharts();
    await fetchAdapters();
    await fetchSettings();
    await fetchOverview();
    connectWebSocket();
  }

  boot();
})();
