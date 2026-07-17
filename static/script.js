/**
 * CyberDroidX — script.js  (FIXED)
 *
 * FIX 1 — IP Reputation flicker:
 *   - _repCache mein data store hota hai (ip → data)
 *   - alert rebuild hone pe cached reputation TURANT render hoti hai
 *   - Loading spinner sirf tab dikhega jab IP pehli baar check ho
 *   - Har poll pe reputation re-fetch NAHI hogi
 *
 * FIX 2 — Polling speed:
 *   - 1s → 2s kiya (reputation API calls race nahi karenge)
 *
 * FIX 3 — IPv6 + Private IP unified handling:
 *   - classifyIP() ek function mein IPv4 private + IPv6 dono handle karta hai
 *   - "Invalid IP address" error ab nahi aayega IPv6 ke liye
 *
 * Baaki sab logic same hai, kuch nahi badla.
 */

let chart;
let lastRisk        = "SAFE";
let shownBlockedIPs = new Set();
let csrfToken       = "";
let allAlerts       = [];

// Reputation cache — ip → data object
// Ek baar fetch hone ke baad yahan rehta hai, alert rebuild pe instantly render hoga
const _repCache = {};

// ── Audio unlock (browser policy) ────────────────────────────────────────────
window.addEventListener("click", () => {
    const sound = document.getElementById("alertSound");
    if (sound) {
        sound.play().then(() => { sound.pause(); sound.currentTime = 0; }).catch(() => {});
    }
}, { once: true });


// ── Tab switching ─────────────────────────────────────────────────────────────
function showTab(tabId, btn) {
    document.querySelectorAll(".tab-content").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.getElementById(tabId).classList.add("active");
    btn.classList.add("active");
}


// ── Main polling function ─────────────────────────────────────────────────────
async function getStats() {
    try {
        const res  = await fetch("/stats?t=" + Date.now());
        const data = await res.json();

        if (data.csrf_token) {
            csrfToken = data.csrf_token;
        }

        document.getElementById("connectivity").innerText = data.connectivity ?? "--";
        document.getElementById("bandwidth").innerText    = data.bandwidth    ?? "--";
        document.getElementById("latency").innerText      = data.latency      ?? "--";
        document.getElementById("totalAlerts").innerText  = data.total_alerts ?? 0;

        updateRisk(data.overall_risk || "SAFE");
        updateIPTable(data.ip_activity || []);
        updateSuricataAlerts(data.suricata_alerts || data.alerts || []);
        updateChart(Number(data.bandwidth) || 0);
        updateBlockedList(data.blocked_ips || []);

        allAlerts = data.suricata_alerts || data.alerts || [];

        if (data.newly_blocked && data.newly_blocked.length > 0) {
            data.newly_blocked.forEach(ip => {
                if (!shownBlockedIPs.has(ip)) {
                    shownBlockedIPs.add(ip);
                    showBlockPopup(ip);
                }
            });
        }

    } catch (error) {
        console.error("Dashboard update failed:", error);
    }
}


// ── Risk display ──────────────────────────────────────────────────────────────
function updateRisk(risk) {
    risk = String(risk || "SAFE").toUpperCase();

    const box = document.getElementById("riskBox");
    box.innerText = "Current Risk: " + risk;
    box.className = "risk";

    if      (risk === "SAFE")   box.classList.add("safe");
    else if (risk === "MEDIUM") box.classList.add("medium");
    else if (risk === "DANGER") box.classList.add("danger");
    else                        box.classList.add("critical");

    const sound = document.getElementById("alertSound");

    if ((risk === "DANGER" || risk === "CRITICAL") &&
        (lastRisk === "SAFE" || lastRisk === "MEDIUM")) {
        if (sound) { sound.currentTime = 0; sound.play().catch(() => {}); }
    } else if (risk === "SAFE") {
        if (sound) { sound.pause(); sound.currentTime = 0; }
    }

    lastRisk = risk;
}


// ── IP Activity Table ─────────────────────────────────────────────────────────
function updateIPTable(activity) {
    const table = document.getElementById("ipTable");
    if (!table) return;
    table.innerHTML = "";

    if (!activity || activity.length === 0) {
        table.innerHTML = `<tr><td colspan="7" style="color:#94a3b8">No IP activity detected</td></tr>`;
        return;
    }

    activity.forEach(row => {
        const risk = String(row.risk || "SAFE").toUpperCase();
        table.innerHTML += `
        <tr>
            <td>${formatTime(row.time)}</td>
            <td title="${escHtml(row.src || "")}">${shortIP(row.src)}</td>
            <td title="${escHtml(row.dst || "")}">${shortIP(row.dst)}</td>
            <td>${escHtml(row.protocol || "N/A")}</td>
            <td>${escHtml(String(row.port || "-"))}</td>
            <td><span class="badge ${risk.toLowerCase()}">${risk}</span></td>
            <td>${escHtml(row.action || "Normal network flow")}</td>
        </tr>`;
    });
}


// ── IP Classifier — IPv4 private, IPv6, public sab ek jagah handle ───────────
function classifyIP(ip) {
    ip = String(ip || "");

    // IPv6
    if (ip.includes(":")) {
        let range  = "IPv6 Address";
        let detail = "Internet Protocol Version 6";
        if (ip === "::1")                        { range = "Loopback";     detail = "::1 — Localhost (IPv6)"; }
        else if (ip.startsWith("fe80"))          { range = "Link-Local";   detail = "fe80::/10 — Local network only, not routable"; }
        else if (ip.startsWith("fc") ||
                 ip.startsWith("fd"))            { range = "Unique Local"; detail = "fc00::/7 — Private IPv6 (like 192.168.x.x)"; }
        return { isLocal: true, version: "IPv6", type: "IPv6", range, detail };
    }

    // IPv4 Private
    if (ip.startsWith("192.168.")) return { isLocal: true, version: "IPv4", type: "Private IP", range: "192.168.x.x",    detail: "Home/Office LAN (Class C Private)" };
    if (ip.startsWith("10."))      return { isLocal: true, version: "IPv4", type: "Private IP", range: "10.x.x.x",       detail: "Large Private Network (Class A Private)" };
    if (ip.startsWith("172."))     return { isLocal: true, version: "IPv4", type: "Private IP", range: "172.16-31.x.x",  detail: "Medium Private Network (Class B Private)" };
    if (ip.startsWith("127."))     return { isLocal: true, version: "IPv4", type: "Private IP", range: "127.x.x.x",      detail: "Loopback / Localhost" };
    if (ip.startsWith("0."))       return { isLocal: true, version: "IPv4", type: "Private IP", range: "0.x.x.x",        detail: "Unspecified Address" };

    // Public IPv4
    return { isLocal: false, version: "IPv4", type: "Public IP" };
}


// ── IP Reputation — fetchReputation + renderReputation ───────────────────────
async function fetchReputation(ip, containerId) {
    // Already cached? Render directly
    if (_repCache[ip]) {
        const box = document.getElementById(containerId);
        if (box) renderReputation(box, _repCache[ip]);
        return;
    }

    const box = document.getElementById(containerId);
    if (!box) return;

    const ipInfo = classifyIP(ip);

    // Local IP (Private IPv4 ya koi bhi IPv6) — no API call
    if (ipInfo.isLocal) {
        _repCache[ip] = { _local: true, ...ipInfo };
        renderReputation(box, _repCache[ip]);
        return;
    }

    // Public IP — AbuseIPDB se check karo
    box.innerHTML = `<div class="rep-box"><span class="rep-loading">🔍 Checking reputation for ${escHtml(ip)}...</span></div>`;

    try {
        const res  = await fetch(`/reputation?ip=${encodeURIComponent(ip)}`);
        const data = await res.json();

        if (data.error) {
            _repCache[ip] = { _error: data.error };
        } else {
            _repCache[ip] = data;
        }
        renderReputation(box, _repCache[ip]);

    } catch (e) {
        box.innerHTML = `<div class="rep-box"><span style="color:#94a3b8">Reputation check failed</span></div>`;
    }
}

function renderReputation(box, data) {
    // Local IP — Private IPv4 ya IPv6
    if (data._local) {
        box.innerHTML = `
            <div class="rep-box">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                    <span style="color:#38bdf8; font-weight:bold;">🔍 IP Classification</span>
                    <span style="color:#86efac; font-weight:bold; font-size:13px;">✅ Internal / Safe</span>
                </div>
                <div style="display:grid; grid-template-columns:1fr 1fr; gap:4px; font-size:12px;">
                    <span style="color:#94a3b8;">📍 Type:</span>
                    <span style="color:#86efac;">${data.version === "IPv6" ? "🌐 IPv6" : "🏠 Private IP"}</span>
                    <span style="color:#94a3b8;">🔖 Range:</span>
                    <span style="color:white;">${escHtml(data.range)}</span>
                    <span style="color:#94a3b8;">ℹ️ Details:</span>
                    <span style="color:#cbd5e1;">${escHtml(data.detail)}</span>
                    <span style="color:#94a3b8;">🔒 Location:</span>
                    <span style="color:#86efac;">Internal Network</span>
                    <span style="color:#94a3b8;">📊 AbuseIPDB:</span>
                    <span style="color:#94a3b8;">Not applicable (${data.version === "IPv6" ? "IPv6" : "private range"})</span>
                </div>
            </div>`;
        return;
    }

    // Error cached
    if (data._error) {
        box.innerHTML = `<div class="rep-box"><span style="color:#94a3b8">⚠️ Reputation: ${escHtml(data._error)}</span></div>`;
        return;
    }

    // Public IP — full AbuseIPDB display
    const score    = data.abuse_score   || 0;
    const reports  = data.total_reports || 0;
    const country  = data.country       || "N/A";
    const isp      = data.isp           || "N/A";
    const lastSeen = data.last_reported || "N/A";

    const color = score >= 75 ? "#ef4444"
                : score >= 40 ? "#f59e0b"
                : score >= 10 ? "#facc15"
                :               "#22c55e";

    const label = score >= 75 ? "High Risk"
                : score >= 40 ? "Suspicious"
                : score >= 10 ? "Low Risk"
                :               "Clean";

    const lastSeenFormatted = lastSeen && lastSeen !== "N/A"
        ? new Date(lastSeen).toLocaleDateString("en-IN")
        : "Never reported";

    box.innerHTML = `
        <div class="rep-box">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                <span style="color:#38bdf8; font-weight:bold;">🔍 IP Reputation — AbuseIPDB</span>
                <span style="color:${color}; font-weight:bold; font-size:14px;">${label}</span>
            </div>
            <div class="rep-score-bar">
                <div class="rep-score-fill" style="width:${score}%; background:${color};"></div>
            </div>
            <div style="display:flex; justify-content:space-between; font-size:12px; color:#94a3b8; margin-bottom:8px;">
                <span>0 — Clean</span>
                <span style="color:${color}; font-weight:bold;">${score}% Malicious</span>
                <span>100 — Dangerous</span>
            </div>
            <div style="display:grid; grid-template-columns:1fr 1fr; gap:4px; font-size:12px;">
                <span style="color:#94a3b8;">📊 Total Reports:</span>
                <span style="color:${reports > 0 ? "#f87171" : "#86efac"};">${reports} times</span>
                <span style="color:#94a3b8;">🌍 Country:</span>
                <span style="color:white;">${escHtml(country)}</span>
                <span style="color:#94a3b8;">🏢 ISP:</span>
                <span style="color:white;">${escHtml(isp)}</span>
                <span style="color:#94a3b8;">📅 Last Reported:</span>
                <span style="color:${lastSeen !== "N/A" ? "#fde68a" : "#86efac"};">${lastSeenFormatted}</span>
            </div>
        </div>`;
}


// ── IDS Alerts ────────────────────────────────────────────────────────────────
function updateSuricataAlerts(alerts) {
    const box = document.getElementById("alerts");
    if (!box) return;
    box.innerHTML = "";

    if (!alerts || alerts.length === 0) {
        box.innerHTML = `<p class="muted">No IDS alerts detected yet... (Suricata monitoring active)</p>`;
        return;
    }

    alerts.slice().reverse().forEach((a, i) => {
        const info       = getEasyExplanation(a.signature);
        const alertClass = info.level === "danger"  ? "danger-alert"
                         : info.level === "warning" ? "medium-alert"
                         : "";
        const safeIp = (a.src || "unknown").replace(/\./g, "-").replace(/:/g, "_");
        const repId  = `rep-${safeIp}-${i}`;

        box.innerHTML += `
        <div class="alert ${alertClass}" style="display:flex; gap:16px; align-items:stretch;">
            <div style="flex:1; min-width:0;">
                <b>${info.title}</b>
                <p><b>Signature:</b> ${escHtml(a.signature || "IDS Alert")}</p>
                <p><b>Meaning:</b> ${info.meaning}</p>
                <p><b>Traffic:</b> ${shortIP(a.src)} &rarr; ${shortIP(a.dst)} (${escHtml(a.protocol || "N/A")})</p>
                <p><b>Port:</b> ${escHtml(String(a.dest_port || "-"))}</p>
                <p><b>Severity:</b> ${escHtml(String(a.severity || "N/A"))}</p>
                <p><b>Suggested Action:</b> ${info.action}</p>
                <small style="color:#94a3b8">${formatTime(a.time)}</small>
            </div>
            <div id="${repId}" style="width:260px; flex-shrink:0; border-left:1px solid #334155; padding-left:14px;">
                <div class="rep-box"><span class="rep-loading">🔍 Loading reputation...</span></div>
            </div>
        </div>`;
    });

    alerts.slice().reverse().forEach((a, i) => {
        if (a.src && a.src !== "N/A") {
            const safeIp = a.src.replace(/\./g, "-").replace(/:/g, "_");
            const repId  = `rep-${safeIp}-${i}`;
            const delay  = _repCache[a.src] ? 0 : i * 300;
            setTimeout(() => fetchReputation(a.src, repId), delay);
        }
    });
}


// ── Blocked IPs list ──────────────────────────────────────────────────────────
function updateBlockedList(ips) {
    const box = document.getElementById("blockedList");
    if (!box) return;

    if (ips.length === 0) {
        box.innerHTML = `<p class="muted">No IPs blocked yet</p>`;
        return;
    }

    box.innerHTML = ips.map(ip => `
        <div style="display:flex; justify-content:space-between; align-items:center;
             background:#1e293b; padding:10px 14px; border-radius:8px; margin:6px 0;
             border-left:4px solid #ef4444;">
            <span style="color:#f87171; font-weight:bold;">🚫 ${escHtml(ip)}</span>
            <button onclick="unblockIP('${escHtml(ip)}')" style="
                background:#854d0e; color:white; border:none;
                padding:6px 12px; border-radius:6px; cursor:pointer; font-size:12px;">
                Unblock
            </button>
        </div>
    `).join("");
}


// ── Unblock IP (with CSRF token) ──────────────────────────────────────────────
async function unblockIP(ip) {
    try {
        const res  = await fetch("/unblock", {
            method:  "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify({ ip: ip, csrf_token: csrfToken })
        });
        const data = await res.json();

        if (data.status === "success") {
            shownBlockedIPs.delete(ip);
            const popup = document.getElementById("blockPopup");
            if (popup) popup.remove();
            showSuccessMsg(`${ip} has been unblocked successfully!`);
        } else {
            showErrorMsg(data.message || "Unblock failed");
        }
    } catch (e) {
        console.error("Unblock error:", e);
    }
}


// ── Block popup ───────────────────────────────────────────────────────────────
function showBlockPopup(ip) {
    const existing = document.getElementById("blockPopup");
    if (existing) existing.remove();

    const popup = document.createElement("div");
    popup.id = "blockPopup";
    popup.innerHTML = `
        <div style="
            position:fixed; top:20px; right:20px; z-index:9999;
            background:#1e293b; border:2px solid #ef4444;
            border-radius:12px; padding:20px; min-width:320px;
            box-shadow:0 0 30px rgba(239,68,68,0.5);
            animation:slideIn 0.3s ease;">
            <div style="color:#ef4444; font-size:18px; font-weight:bold; margin-bottom:8px;">
                🚨 Threat Automatically Blocked!
            </div>
            <div style="color:#cbd5e1; margin-bottom:4px;">Dangerous IP detected and blocked:</div>
            <div style="color:#f87171; font-size:16px; font-weight:bold; margin-bottom:12px;">
                ${escHtml(ip)}
            </div>
            <div style="color:#94a3b8; font-size:13px; margin-bottom:14px;">
                Firewall rule added automatically (${navigator.platform.toLowerCase().includes("win") ? "Windows netsh" : "iptables"}).
            </div>
            <button onclick="unblockIP('${escHtml(ip)}')" style="
                background:#854d0e; color:white; border:none;
                padding:8px 16px; border-radius:8px; cursor:pointer;
                font-size:13px; margin-right:8px;">Unblock this IP</button>
            <button onclick="document.getElementById('blockPopup').remove()" style="
                background:#334155; color:white; border:none;
                padding:8px 16px; border-radius:8px; cursor:pointer;
                font-size:13px;">Dismiss</button>
        </div>`;

    document.body.appendChild(popup);
    setTimeout(() => { const p = document.getElementById("blockPopup"); if (p) p.remove(); }, 15000);
}


// ── Bandwidth Chart ───────────────────────────────────────────────────────────
function updateChart(value) {
    const ctx = document.getElementById("chart");
    if (!ctx) return;

    if (!chart) {
        chart = new Chart(ctx, {
            type: "line",
            data: {
                labels:   [],
                datasets: [{
                    label:           "Bandwidth KB/s",
                    data:            [],
                    borderColor:     "cyan",
                    backgroundColor: "rgba(0,255,255,0.05)",
                    tension:         0.35,
                    pointRadius:     3
                }]
            },
            options: {
                responsive:          true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales:  { y: { beginAtZero: true } }
            }
        });
    }

    chart.data.labels.push(new Date().toLocaleTimeString());
    chart.data.datasets[0].data.push(value);

    if (chart.data.labels.length > 15) {
        chart.data.labels.shift();
        chart.data.datasets[0].data.shift();
    }

    chart.update();
}


// ── Raw Suricata Log loader ───────────────────────────────────────────────────
async function loadSuricataLog() {
    const box = document.getElementById("rawLogBox");
    if (!box) return;

    box.innerHTML = `<p class="muted">Loading...</p>`;

    try {
        const res  = await fetch("/suricata-log?t=" + Date.now());
        const data = await res.json();

        if (!data.lines || data.lines.length === 0) {
            box.innerHTML = `<p class="muted">Log is empty or Suricata is not running.</p>`;
            return;
        }

        box.innerHTML = data.lines.map(line => {
            let cls = "log-line";
            const low = line.toLowerCase();
            if (low.includes("notice"))  cls += " notice";
            if (low.includes("warning")) cls += " warning";
            if (low.includes("error") || low.includes("failed")) cls += " error";
            return `<div class="${cls}">${escHtml(line)}</div>`;
        }).join("");

        box.scrollTop = box.scrollHeight;

    } catch (e) {
        box.innerHTML = `<p class="muted">Log load error: ${e.message}</p>`;
    }
}


// ── CSV Export ────────────────────────────────────────────────────────────────
function exportAlertsCSV() {
    if (!allAlerts || allAlerts.length === 0) {
        showErrorMsg("No alerts available to export.");
        return;
    }

    const headers = ["Time", "Source IP", "Destination IP", "Protocol", "Port", "Signature", "Category", "Severity"];
    const rows    = allAlerts.map(a => [
        a.time       || "N/A",
        a.src        || "N/A",
        a.dst        || "N/A",
        a.protocol   || "N/A",
        a.dest_port  || "-",
        `"${(a.signature || "N/A").replace(/"/g, "'")}"`,
        a.category   || "N/A",
        a.severity   || "N/A"
    ]);

    let csv = headers.join(",") + "\n";
    rows.forEach(r => { csv += r.join(",") + "\n"; });

    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement("a");
    a.href     = url;
    a.download = `cyberdroidx_alerts_${new Date().toISOString().slice(0,10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);

    showSuccessMsg(`${allAlerts.length} alerts exported to CSV successfully!`);
}


// ── Signature explanation ─────────────────────────────────────────────────────
function getEasyExplanation(signature) {
    const s = String(signature || "").toLowerCase();

    if (s.includes("syn flood") || s.includes("flood attack") || s.includes("dos") || s.includes("ddos")) {
        return {
            title:   "DoS / Flood Attack Detected",
            meaning: "A large number of connection requests are being sent from a single source — this can crash or overwhelm the server.",
            action:  "Block this IP immediately.",
            level:   "danger"
        };
    }
    if (s.includes("icmp flood") || s.includes("ping attack")) {
        return {
            title:   "ICMP Flood Attack Detected",
            meaning: "Excessive ICMP ping packets are being received — this may be an attempt to saturate network bandwidth.",
            action:  "Block this IP immediately.",
            level:   "danger"
        };
    }
    if (s.includes("brute force") || s.includes("ssh brute") || s.includes("http brute")) {
        return {
            title:   "Brute Force Attack Detected",
            meaning: "Repeated login attempts detected from a single source — likely attempting to crack credentials.",
            action:  "Block this IP and review authentication logs.",
            level:   "warning"
        };
    }
    if (s.includes("exploit") || s.includes("shellcode") || s.includes("backdoor")) {
        return {
            title:   "Exploit / Malware Activity Detected",
            meaning: "A source is attempting to exploit a vulnerability or execute malicious code on your system.",
            action:  "Immediately investigate and isolate the affected system.",
            level:   "warning"
        };
    }
    if (s.includes("syn scan") || s.includes("port scan") || s.includes("nmap")) {
        return {
            title:   "Port Scan Detected",
            meaning: "A device is scanning your system for open ports — this is typically reconnaissance before an attack.",
            action:  "Review the source IP and block if suspicious.",
            level:   "warning"
        };
    }
    if (s.includes("icmp") || s.includes("ping")) {
        return {
            title:   "ICMP Ping Activity Detected",
            meaning: "ICMP ping traffic detected from this source. Repeated pings can indicate network probing.",
            action:  "Monitor this activity closely.",
            level:   "warning"
        };
    }
    return {
        title:   "IDS Alert Detected",
        meaning: "Suricata detected network traffic matching a security rule. Manual review recommended.",
        action:  "Review and monitor this traffic.",
        level:   "info"
    };
}


// ── Utility functions ─────────────────────────────────────────────────────────
function formatTime(rawTime) {
    if (!rawTime) return "N/A";
    try {
        const fixed = String(rawTime).replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
        const date  = new Date(fixed);
        if (isNaN(date.getTime())) return rawTime;
        return date.toLocaleString("en-IN", {
            day: "2-digit", month: "short", year: "numeric",
            hour: "2-digit", minute: "2-digit", hour12: true
        });
    } catch (e) {
        return rawTime;
    }
}

function shortIP(ip) {
    if (!ip) return "N/A";
    ip = String(ip);
    return ip.includes(":") ? ip.substring(0, 22) + "..." : ip;
}

function escHtml(str) {
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function showSuccessMsg(msg) {
    const div = document.createElement("div");
    div.style.cssText = `
        position:fixed; top:20px; right:20px; z-index:9999;
        background:#14532d; border:2px solid #22c55e;
        border-radius:12px; padding:16px 20px;
        color:#86efac; font-weight:bold;
        box-shadow:0 0 20px rgba(34,197,94,0.4);`;
    div.innerText = "✅ " + msg;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 4000);
}

function showErrorMsg(msg) {
    const div = document.createElement("div");
    div.style.cssText = `
        position:fixed; top:20px; right:20px; z-index:9999;
        background:#7f1d1d; border:2px solid #ef4444;
        border-radius:12px; padding:16px 20px;
        color:#fca5a5; font-weight:bold;
        box-shadow:0 0 20px rgba(239,68,68,0.4);`;
    div.innerText = "❌ " + msg;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 4000);
}

// ── Start — polling har 2 seconds ─────────────────────────────────────────────
getStats();
setInterval(getStats, 2000);