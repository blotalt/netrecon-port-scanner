(() => {
  const el = {
    modeBadge: document.getElementById("modeBadge"),
    modeText: document.getElementById("modeText"),
    demoBanner: document.getElementById("demoBanner"),
    scanForm: document.getElementById("scanForm"),
    targetInput: document.getElementById("targetInput"),
    portsInput: document.getElementById("portsInput"),
    timeoutInput: document.getElementById("timeoutInput"),
    timeoutValue: document.getElementById("timeoutValue"),
    workersInput: document.getElementById("workersInput"),
    workersValue: document.getElementById("workersValue"),
    bannerToggle: document.getElementById("bannerToggle"),
    scanBtn: document.getElementById("scanBtn"),
    clearBtn: document.getElementById("clearBtn"),
    nmapCmd: document.getElementById("nmapCmd"),
    copyNmapBtn: document.getElementById("copyNmapBtn"),
    labStatusPill: document.getElementById("labStatusPill"),
    labStatusText: document.getElementById("labStatusText"),
    labToggleBtn: document.getElementById("labToggleBtn"),
    quickLabScanBtn: document.getElementById("quickLabScanBtn"),
    statOpen: document.getElementById("statOpen"),
    statScanned: document.getElementById("statScanned"),
    statElapsed: document.getElementById("statElapsed"),
    statIp: document.getElementById("statIp"),
    resultsSubtitle: document.getElementById("resultsSubtitle"),
    errorBox: document.getElementById("errorBox"),
    resultsBody: document.getElementById("resultsBody"),
    exportJsonBtn: document.getElementById("exportJsonBtn"),
    exportCsvBtn: document.getElementById("exportCsvBtn"),
  };

  let liveBackend = false;
  let labRunning = false;
  let lastScan = null;

  const DEMO_SERVICES = [
    { port: 2121, service: "ftp-proxy", banner: "220 LabFTP Server 2.1 Ready", probe: "passive", latency_ms: 0.42 },
    { port: 2222, service: "ssh-alt", banner: "SSH-2.0-OpenSSH_9.6p1 LabMock", probe: "passive", latency_ms: 0.38 },
    { port: 8080, service: "http-alt", banner: "HTTP/1.1 200 OK | Server: LabMockHTTP/1.0", probe: "http-head", latency_ms: 0.71 },
  ];

  function updateNmapCommand() {
    const target = el.targetInput.value.trim() || "127.0.0.1";
    const ports = el.portsInput.value.trim() || "1-1024";
    const versionFlag = el.bannerToggle.checked ? "-sV " : "";
    el.nmapCmd.textContent = `nmap -sT ${versionFlag}-p ${ports} ${target}`;
  }

  function setLabUI(running) {
    labRunning = running;
    el.labStatusText.textContent = running ? "Running (127.0.0.1)" : "Stopped";
    el.labStatusPill.className = `pill ${running ? "pill-live" : "pill-muted"}`;
    el.labToggleBtn.textContent = running ? "Stop Mock Lab" : "Start Mock Lab";
    el.labToggleBtn.classList.toggle("is-stop", running);
  }

  function showError(msg) {
    el.errorBox.textContent = msg;
    el.errorBox.classList.remove("hidden");
  }

  function clearError() {
    el.errorBox.classList.add("hidden");
    el.errorBox.textContent = "";
  }

  function escapeHtml(str) {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function parsePortsClient(spec) {
    const ports = new Set();
    for (const rawPart of spec.split(",")) {
      const part = rawPart.trim();
      if (!part) continue;
      if (part.includes("-")) {
        const [a, b] = part.split("-").map((n) => Number.parseInt(n.trim(), 10));
        if (!Number.isInteger(a) || !Number.isInteger(b) || a < 1 || b > 65535 || a > b) {
          throw new Error(`Invalid port range: ${part}`);
        }
        for (let p = a; p <= b; p++) ports.add(p);
      } else {
        const p = Number.parseInt(part, 10);
        if (!Number.isInteger(p) || p < 1 || p > 65535) {
          throw new Error(`Invalid port number: ${part}`);
        }
        ports.add(p);
      }
    }
    if (ports.size === 0) throw new Error("No valid ports specified.");
    return [...ports].sort((a, b) => a - b);
  }

  function renderResults(data) {
    lastScan = data;
    el.statOpen.textContent = data.open_count;
    el.statScanned.textContent = data.ports_scanned;
    el.statElapsed.textContent = `${data.elapsed_seconds.toFixed(2)}s`;
    el.statIp.textContent = data.ip;

    const modeNote = liveBackend ? "Live Python TCP sockets" : "Simulated browser lab";
    el.resultsSubtitle.textContent = `${data.target} (${data.ip}) — ${data.open_count} open out of ${data.ports_scanned} ports (${modeNote})`;

    el.exportJsonBtn.disabled = false;
    el.exportCsvBtn.disabled = false;

    if (!data.results.length) {
      el.resultsBody.innerHTML = `
        <tr class="empty-row">
          <td colspan="6">No open ports found in the specified range. ${!labRunning ? "Try starting the Mock Lab first." : ""}</td>
        </tr>`;
      return;
    }

    el.resultsBody.innerHTML = data.results
      .map((r) => {
        const bannerText = r.banner ? escapeHtml(r.banner) : '<span class="muted">(no banner)</span>';
        const probeClass = r.probe === "passive" ? "passive" : r.probe === "http-head" ? "http-head" : "";
        return `
          <tr>
            <td class="port-cell">${r.port}/tcp</td>
            <td><span class="state-pill">open</span></td>
            <td><code>${escapeHtml(r.service)}</code></td>
            <td><span class="probe-pill ${probeClass}">${escapeHtml(r.probe || "none")}</span></td>
            <td class="mono">${r.latency_ms} ms</td>
            <td class="banner-cell">${bannerText}</td>
          </tr>`;
      })
      .join("");
  }

  async function detectBackend() {
    try {
      const res = await fetch("/api/health", { cache: "no-store" });
      if (!res.ok) throw new Error("No backend");
      const data = await res.json();
      if (data.ok) {
        liveBackend = true;
        el.modeBadge.className = "pill pill-live";
        el.modeText.textContent = "Live Python Socket Backend";
        el.demoBanner.classList.add("hidden");
        setLabUI(Boolean(data.lab?.running));
        return;
      }
    } catch {
      // Fallback to interactive browser demo mode (e.g., GitHub Pages / static preview)
    }

    liveBackend = false;
    el.modeBadge.className = "pill pill-demo";
    el.modeText.textContent = "Browser Demo Mode";
    el.demoBanner.classList.remove("hidden");
    setLabUI(true);
  }

  async function runDemoScan(target, portSpec, grabBanners) {
    const ports = parsePortsClient(portSpec);
    const t0 = performance.now();
    await new Promise((r) => setTimeout(r, Math.min(600, 140 + ports.length * 4)));

    const isLocal = target === "127.0.0.1" || target === "localhost";
    const results =
      isLocal && labRunning
        ? DEMO_SERVICES.filter((svc) => ports.includes(svc.port)).map((svc) => ({
            ...svc,
            banner: grabBanners ? svc.banner : "",
            probe: grabBanners ? svc.probe : "skipped",
          }))
        : [];

    const elapsed = (performance.now() - t0) / 1000;
    return {
      target,
      ip: isLocal ? "127.0.0.1" : "192.0.2.10 (demo)",
      ports_scanned: ports.length,
      open_count: results.length,
      elapsed_seconds: elapsed,
      results,
    };
  }

  async function executeScan() {
    clearError();
    const target = el.targetInput.value.trim();
    const ports = el.portsInput.value.trim();
    const timeout = Number.parseFloat(el.timeoutInput.value);
    const workers = Number.parseInt(el.workersInput.value, 10);
    const grab_banners = el.bannerToggle.checked;

    el.scanBtn.disabled = true;
    el.scanBtn.querySelector(".btn-label").textContent = "Scanning...";

    try {
      let data;
      if (liveBackend) {
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target, ports, timeout, workers, grab_banners }),
        });
        data = await res.json();
        if (!res.ok) throw new Error(data.error || "Scan failed");
      } else {
        data = await runDemoScan(target, ports, grab_banners);
      }
      renderResults(data);
    } catch (err) {
      showError(err.message || "Unexpected error during scan.");
    } finally {
      el.scanBtn.disabled = false;
      el.scanBtn.querySelector(".btn-label").textContent = "Run Port Scan";
    }
  }

  async function toggleLab() {
    clearError();
    if (!liveBackend) {
      setLabUI(!labRunning);
      return;
    }

    el.labToggleBtn.disabled = true;
    try {
      const endpoint = labRunning ? "/api/lab/stop" : "/api/lab/start";
      const res = await fetch(endpoint, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Could not toggle lab services");
      setLabUI(Boolean(data.running));
    } catch (err) {
      showError(err.message);
    } finally {
      el.labToggleBtn.disabled = false;
    }
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // Event listeners
  el.scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    executeScan();
  });

  el.targetInput.addEventListener("input", updateNmapCommand);
  el.portsInput.addEventListener("input", updateNmapCommand);
  el.bannerToggle.addEventListener("change", updateNmapCommand);

  el.timeoutInput.addEventListener("input", () => {
    el.timeoutValue.textContent = `${Number(el.timeoutInput.value).toFixed(1)}s`;
  });

  el.workersInput.addEventListener("input", () => {
    el.workersValue.textContent = el.workersInput.value;
  });

  document.querySelectorAll(".chip[data-ports]").forEach((btn) => {
    btn.addEventListener("click", () => {
      el.portsInput.value = btn.dataset.ports;
      updateNmapCommand();
    });
  });

  el.copyNmapBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(el.nmapCmd.textContent);
      el.copyNmapBtn.textContent = "Copied!";
      setTimeout(() => (el.copyNmapBtn.textContent = "Copy"), 1400);
    } catch {
      el.copyNmapBtn.textContent = "Failed";
      setTimeout(() => (el.copyNmapBtn.textContent = "Copy"), 1400);
    }
  });

  el.labToggleBtn.addEventListener("click", toggleLab);

  el.quickLabScanBtn.addEventListener("click", async () => {
    el.targetInput.value = "127.0.0.1";
    el.portsInput.value = "2120-2125,2220-2225,8078-8082";
    el.bannerToggle.checked = true;
    updateNmapCommand();
    if (!labRunning) {
      await toggleLab();
    }
    executeScan();
  });

  el.clearBtn.addEventListener("click", () => {
    lastScan = null;
    clearError();
    el.statOpen.textContent = "—";
    el.statScanned.textContent = "—";
    el.statElapsed.textContent = "—";
    el.statIp.textContent = "—";
    el.resultsSubtitle.textContent = "Run a scan to map listening services.";
    el.exportJsonBtn.disabled = true;
    el.exportCsvBtn.disabled = true;
    el.resultsBody.innerHTML = `<tr class="empty-row"><td colspan="6">Results cleared.</td></tr>`;
  });

  el.exportJsonBtn.addEventListener("click", () => {
    if (!lastScan) return;
    downloadFile(`scan-${lastScan.target}.json`, JSON.stringify(lastScan, null, 2), "application/json");
  });

  el.exportCsvBtn.addEventListener("click", () => {
    if (!lastScan) return;
    const header = "port,state,service,probe,latency_ms,banner";
    const rows = lastScan.results.map(
      (r) => `${r.port},open,${r.service},${r.probe},${r.latency_ms},"${String(r.banner || "").replaceAll('"', '""')}"`
    );
    downloadFile(`scan-${lastScan.target}.csv`, [header, ...rows].join("\n"), "text/csv");
  });

  updateNmapCommand();
  detectBackend();
})();
