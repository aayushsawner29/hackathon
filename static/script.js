let chart;
let lastRisk = "SAFE";
let shownBlockedIPs = new Set();

window.addEventListener("click", () => {
    const sound = document.getElementById("alertSound");
    if(sound){
        sound.play().then(() => {
            sound.pause();
            sound.currentTime = 0;
        }).catch(() => {});
    }
}, { once: true });

async function getStats(){
    try{
        const res = await fetch('/stats?t=' + Date.now());
        const data = await res.json();

        document.getElementById("connectivity").innerText = data.connectivity ?? "--";
        document.getElementById("bandwidth").innerText = data.bandwidth ?? "--";
        document.getElementById("latency").innerText = data.latency ?? "--";
        document.getElementById("totalAlerts").innerText = data.total_alerts ?? 0;

        updateRisk(data.overall_risk || "SAFE");
        updateIPTable(data.ip_activity || []);
        updateSuricataAlerts(data.suricata_alerts || data.alerts || []);
        updateChart(Number(data.bandwidth) || 0);
        updateBlockedList(data.blocked_ips || []);

        // Popup dikhao naye blocked IPs ke liye
        if(data.newly_blocked && data.newly_blocked.length > 0){
            data.newly_blocked.forEach(ip => {
                if(!shownBlockedIPs.has(ip)){
                    shownBlockedIPs.add(ip);
                    showBlockPopup(ip);
                }
            });
        }

    }catch(error){
        console.error("Dashboard update failed:", error);
    }
}

function showBlockPopup(ip){
    // Purana popup hatao agar ho
    const existing = document.getElementById("blockPopup");
    if(existing) existing.remove();

    const popup = document.createElement("div");
    popup.id = "blockPopup";
    popup.innerHTML = `
        <div style="
            position:fixed; top:20px; right:20px; z-index:9999;
            background:#1e293b; border:2px solid #ef4444;
            border-radius:12px; padding:20px; min-width:320px;
            box-shadow: 0 0 30px rgba(239,68,68,0.5);
            animation: slideIn 0.3s ease;
        ">
            <div style="color:#ef4444; font-size:18px; font-weight:bold; margin-bottom:8px;">
                🚨 Threat Automatically Blocked!
            </div>
            <div style="color:#cbd5e1; margin-bottom:4px;">
                Dangerous IP detected and blocked:
            </div>
            <div style="color:#f87171; font-size:16px; font-weight:bold; margin-bottom:12px;">
                ${ip}
            </div>
            <div style="color:#94a3b8; font-size:13px; margin-bottom:14px;">
                Windows Firewall rule has been added automatically.
            </div>
            <button onclick="unblockIP('${ip}')" style="
                background:#854d0e; color:white; border:none;
                padding:8px 16px; border-radius:8px; cursor:pointer;
                font-size:13px; margin-right:8px;
            ">Unblock this IP</button>
            <button onclick="document.getElementById('blockPopup').remove()" style="
                background:#334155; color:white; border:none;
                padding:8px 16px; border-radius:8px; cursor:pointer;
                font-size:13px;
            ">Dismiss</button>
        </div>
    `;

    document.body.appendChild(popup);

    // 15 second baad auto close
    setTimeout(() => {
        if(document.getElementById("blockPopup")){
            document.getElementById("blockPopup").remove();
        }
    }, 15000);
}

async function unblockIP(ip){
    try{
        const res = await fetch('/unblock', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ip: ip})
        });
        const data = await res.json();

        if(data.status === "success"){
            shownBlockedIPs.delete(ip);
            const popup = document.getElementById("blockPopup");
            if(popup) popup.remove();
            showSuccessMsg(`${ip} has been unblocked successfully!`);
        }
    }catch(e){
        console.error("Unblock failed:", e);
    }
}

function showSuccessMsg(msg){
    const div = document.createElement("div");
    div.style.cssText = `
        position:fixed; top:20px; right:20px; z-index:9999;
        background:#14532d; border:2px solid #22c55e;
        border-radius:12px; padding:16px 20px;
        color:#86efac; font-weight:bold;
        box-shadow: 0 0 20px rgba(34,197,94,0.4);
    `;
    div.innerText = "✅ " + msg;
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 4000);
}

function updateBlockedList(ips){
    let box = document.getElementById("blockedList");
    if(!box) return;

    if(ips.length === 0){
        box.innerHTML = `<p class="muted">No IPs blocked yet</p>`;
        return;
    }

    box.innerHTML = ips.map(ip => `
        <div style="display:flex; justify-content:space-between; align-items:center;
             background:#1e293b; padding:10px 14px; border-radius:8px; margin:6px 0;
             border-left:4px solid #ef4444;">
            <span style="color:#f87171; font-weight:bold;">🚫 ${ip}</span>
            <button onclick="unblockIP('${ip}')" style="
                background:#854d0e; color:white; border:none;
                padding:6px 12px; border-radius:6px; cursor:pointer; font-size:12px;
            ">Unblock</button>
        </div>
    `).join("");
}

function updateRisk(risk){
    risk = String(risk || "SAFE").toUpperCase();

    const box = document.getElementById("riskBox");
    box.innerText = "Current Risk: " + risk;
    box.className = "risk";

    if(risk === "SAFE")         box.classList.add("safe");
    else if(risk === "LOW")     box.classList.add("low");
    else if(risk === "WARNING") box.classList.add("warning");
    else if(risk === "DANGER")  box.classList.add("danger");
    else                        box.classList.add("critical");

    const sound = document.getElementById("alertSound");

    if((risk === "DANGER" || risk === "CRITICAL") && (lastRisk === "SAFE" || lastRisk === "LOW" || lastRisk === "WARNING")){
        if(sound){
            sound.currentTime = 0;
            sound.play().catch(() => {});
        }
    } else if(risk === "SAFE"){
        if(sound){
            sound.pause();
            sound.currentTime = 0;
        }
    }

    lastRisk = risk;
}

function formatTime(rawTime){
    if(!rawTime) return "N/A";
    try{
        const fixed = String(rawTime).replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
        const date = new Date(fixed);
        if(isNaN(date.getTime())) return rawTime;
        return date.toLocaleString("en-IN", {
            day:"2-digit", month:"short", year:"numeric",
            hour:"2-digit", minute:"2-digit", hour12:true
        });
    }catch(e){
        return rawTime;
    }
}

function shortIP(ip){
    if(!ip) return "N/A";
    ip = String(ip);
    if(ip.includes(":")) return ip.substring(0, 22) + "...";
    return ip;
}

function getEasyExplanation(signature){
    signature = String(signature || "").toLowerCase();

    if(signature.includes("syn flood") || signature.includes("flood attack")){
        return {
            title: "SYN Flood Attack Detected",
            meaning: "A large number of TCP connection requests detected from a single source. This is a DoS-style attack that can crash the server.",
            action: "Block this IP immediately.",
            level: "danger"
        };
    }
    if(signature.includes("icmp flood attack") || signature.includes("ping attack")){
        return {
            title: "ICMP Flood Attack Detected",
            meaning: "Excessive ping packets detected. This may be an attempt to overwhelm the network.",
            action: "Block this IP immediately.",
            level: "danger"
        };
    }
    if(signature.includes("icmp") || signature.includes("ping")){
        return {
            title: "ICMP Ping Detected",
            meaning: "Ping traffic detected. Repeated pings can be suspicious.",
            action: "Monitor this activity.",
            level: "warning"
        };
    }
    if(signature.includes("syn scan") || signature.includes("scan")){
        return {
            title: "Port Scan Detected",
            meaning: "A device is scanning open ports on your system. This could be preparation for an attack.",
            action: "Review the source IP and block if suspicious.",
            level: "warning"
        };
    }
    return {
        title: "IDS Alert Detected",
        meaning: "Suricata detected traffic matching a security rule.",
        action: "Review and monitor this traffic.",
        level: "info"
    };
}

function updateIPTable(activity){
    const table = document.getElementById("ipTable");
    if(!table) return;
    table.innerHTML = "";

    if(!activity || activity.length === 0){
        table.innerHTML = `<tr><td colspan="7" style="color:#94a3b8">No IP activity detected</td></tr>`;
        return;
    }

    activity.forEach(row => {
        const risk = String(row.risk || "SAFE").toUpperCase();
        table.innerHTML += `
        <tr>
            <td>${formatTime(row.time)}</td>
            <td title="${row.src || ""}">${shortIP(row.src)}</td>
            <td title="${row.dst || ""}">${shortIP(row.dst)}</td>
            <td>${row.protocol || "N/A"}</td>
            <td>${row.port || "-"}</td>
            <td><span class="badge ${risk.toLowerCase()}">${risk}</span></td>
            <td>${row.action || "Normal network flow"}</td>
        </tr>`;
    });
}

function updateSuricataAlerts(alerts){
    const box = document.getElementById("alerts");
    if(!box) return;
    box.innerHTML = "";

    if(!alerts || alerts.length === 0){
        box.innerHTML = `<p class="muted">No IDS alerts detected yet... (Suricata monitoring active)</p>`;
        return;
    }

    alerts.slice().reverse().forEach(a => {
        const info = getEasyExplanation(a.signature);
        const alertClass = info.level === "danger" ? "danger-alert" : info.level === "warning" ? "warning-alert" : "";

        box.innerHTML += `
        <div class="alert ${alertClass}">
            <b>${info.title}</b>
            <p><b>Signature:</b> ${a.signature || "IDS Alert"}</p>
            <p><b>Meaning:</b> ${info.meaning}</p>
            <p><b>Traffic:</b> ${shortIP(a.src)} &rarr; ${shortIP(a.dst)} (${a.protocol || "N/A"})</p>
            <p><b>Port:</b> ${a.dest_port || "-"}</p>
            <p><b>Severity:</b> ${a.severity || "N/A"}</p>
            <p><b>Suggested Action:</b> ${info.action}</p>
            <small style="color:#94a3b8">${formatTime(a.time)}</small>
        </div>`;
    });
}

function updateChart(value){
    const ctx = document.getElementById("chart");
    if(!ctx) return;

    if(!chart){
        chart = new Chart(ctx,{
            type:"line",
            data:{
                labels:[],
                datasets:[{
                    label:"Bandwidth KB/s",
                    data:[],
                    borderColor:"cyan",
                    backgroundColor:"rgba(0,255,255,0.05)",
                    tension:0.35,
                    pointRadius:3
                }]
            },
            options:{
                responsive:true,
                maintainAspectRatio:false,
                plugins:{ legend:{ display:false } },
                scales:{ y:{ beginAtZero:true } }
            }
        });
    }

    chart.data.labels.push(new Date().toLocaleTimeString());
    chart.data.datasets[0].data.push(value);

    if(chart.data.labels.length > 15){
        chart.data.labels.shift();
        chart.data.datasets[0].data.shift();
    }

    chart.update();
}

getStats();
setInterval(getStats, 2000);