"""
CyberDroidX - AI Network Security Dashboard
app.py — Main Flask Application

FIXES IN THIS VERSION:
  EMAIL FIX:
    - Timeout 10s → 15s (slow networks ke liye)
    - SSL try karne ke baad TLS fallback — same as before
    - sent_email_alerts set ka max size 500 rakha — memory leak prevention
    - Final "EMAIL SENT / FAILED" clearly print hoga terminal mein
    - Gmail App Password guide URL clearly print hoga on auth failure

  IP REPUTATION FIX (server side — unchanged, no changes needed here):
    - Reputation caching 30 min already tha — theek hai
    - Rate limit 429 already handle tha — theek hai

  BAAKI SAB SAME HAI — logic, routes, risk patterns, firewall commands, CSRF
"""

import os
import re
import secrets
import platform
import subprocess
import smtplib
import threading
import requests as req_lib

from flask import Flask, jsonify, render_template, request, redirect, session
from datetime import datetime, timezone, timedelta
from email.mime.text import MIMEText

from monitor import get_network_stats
from suricata_reader import read_suricata_data


# ═══════════════════════════════════════════════════════════════
#  App Setup
# ═══════════════════════════════════════════════════════════════
app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))

APP_START_TIME = datetime.now(timezone.utc)

EMAIL_ADDRESS      = os.environ.get("EMAIL_ADDRESS", "")
EMAIL_APP_PASSWORD = os.environ.get("EMAIL_APP_PASSWORD", "")
TO_EMAIL           = os.environ.get("TO_EMAIL", EMAIL_ADDRESS)


# ═══════════════════════════════════════════════════════════════
#  Global State
# ═══════════════════════════════════════════════════════════════
email_sent        = False
sent_email_alerts = set()
blocked_ips       = set()

CURRENT_OS = platform.system().lower()   # "windows" | "linux" | "darwin"

# Max size for sent_email_alerts — memory leak prevention
_MAX_SENT_ALERTS = 500


# ═══════════════════════════════════════════════════════════════
#  AbuseIPDB — IP Reputation Config
# ═══════════════════════════════════════════════════════════════
ABUSEIPDB_API_KEY = os.environ.get(
    "ABUSEIPDB_API_KEY",
    "b81d126bb6a2243efb98f574a629eb042e27938ebc2f6317f4eba3ae40d86a43d9a1f2e2de67bdab"
)

_reputation_cache: dict = {}
_CACHE_TTL = timedelta(minutes=30)


# ═══════════════════════════════════════════════════════════════
#  IP Validation
# ═══════════════════════════════════════════════════════════════
_IP_REGEX = re.compile(
    r"^(25[0-5]|2[0-4]\d|[01]?\d\d?)\."
    r"(25[0-5]|2[0-4]\d|[01]?\d\d?)\."
    r"(25[0-5]|2[0-4]\d|[01]?\d\d?)\."
    r"(25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)

def is_valid_ip(ip) -> bool:
    return bool(ip and isinstance(ip, str) and _IP_REGEX.match(ip.strip()))


# ═══════════════════════════════════════════════════════════════
#  Risk Signature Patterns
# ═══════════════════════════════════════════════════════════════
DANGER_PATTERNS = [
    "syn flood attack detected",
    "icmp flood attack detected",
    "udp flood",
    "flood attack",
    "dos attack",
    "ddos",
    "denial of service",
]

WARNING_PATTERNS = [
    "syn scan",
    "possible syn scan",
    "port scan",
    "portscan",
    "nmap",
    "brute force",
    "ssh brute",
    "http brute",
    "ftp brute",
    "exploit",
    "shellcode",
    "trojan",
    "malware",
    "backdoor",
    "icmp",
    "ping",
]

def _is_danger(sig: str) -> bool:
    s = sig.lower()
    return any(p in s for p in DANGER_PATTERNS)

def _is_warning(sig: str) -> bool:
    s = sig.lower()
    return any(p in s for p in WARNING_PATTERNS)


# ═══════════════════════════════════════════════════════════════
#  CSRF Token
# ═══════════════════════════════════════════════════════════════
def get_csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]

def is_valid_csrf(token: str) -> bool:
    return bool(token and token == session.get("csrf_token"))

@app.context_processor
def inject_csrf():
    return dict(csrf_token=get_csrf_token)


# ═══════════════════════════════════════════════════════════════
#  Email Sender — FIXED
#
#  Changes from original:
#    1. timeout 10s → 15s  (slow / throttled networks ke liye)
#    2. sent_email_alerts set size cap  (memory leak prevention)
#    3. Final result CLEARLY print hoga:
#         ✅ EMAIL SENT SUCCESSFULLY via SSL/TLS
#         ❌ EMAIL SENDING FAILED — both SSL and TLS failed
#    4. Gmail App Password guide clearly shown on auth error
#
#  Jo nahi badla:
#    - daemon=False thread  (same)
#    - SSL port 465 first, TLS port 587 fallback  (same)
#    - Credential check logic  (same)
# ═══════════════════════════════════════════════════════════════
def send_email_alert(subject: str, body: str):
    def _send():
        print(f"\n[EMAIL] ── Alert Email Sending ──────────────────")
        print(f"[EMAIL] Subject : {subject}")
        print(f"[EMAIL] From    : {EMAIL_ADDRESS}")
        print(f"[EMAIL] To      : {TO_EMAIL}")

        if not EMAIL_ADDRESS or not EMAIL_APP_PASSWORD:
            print("[EMAIL] ❌ Credentials nahi mile — email nahi jaayega!")
            print(f"[EMAIL]    EMAIL_ADDRESS      = '{EMAIL_ADDRESS}'")
            print(f"[EMAIL]    EMAIL_APP_PASSWORD = '{EMAIL_APP_PASSWORD}'")
            print("[EMAIL]    start_ids.bat mein yeh lines honi chahiye:")
            print("[EMAIL]      set EMAIL_ADDRESS=aapki@gmail.com")
            print("[EMAIL]      set EMAIL_APP_PASSWORD=xxxx xxxx xxxx xxxx")
            print("[EMAIL]    App Password yahan banao: https://myaccount.google.com/apppasswords")
            print("[EMAIL] ─────────────────────────────────────────\n")
            return

        msg            = MIMEText(body)
        msg["Subject"] = subject
        msg["From"]    = EMAIL_ADDRESS
        msg["To"]      = TO_EMAIL

        ssl_ok = False
        tls_ok = False

        # ── Method 1: SSL port 465 ──────────────────────────
        try:
            print("[EMAIL] Trying SSL (port 465)...")
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as server:
                server.login(EMAIL_ADDRESS, EMAIL_APP_PASSWORD)
                server.send_message(msg)
            print("[EMAIL] ✅ EMAIL SENT SUCCESSFULLY via SSL (port 465)!")
            ssl_ok = True
        except smtplib.SMTPAuthenticationError as e:
            print(f"[EMAIL] ❌ SSL Auth error: {e}")
            print("[EMAIL]    → Gmail App Password galat hai ya 2-Step Verification off hai")
            print("[EMAIL]    → App Password banao: https://myaccount.google.com/apppasswords")
        except Exception as e:
            print(f"[EMAIL] ❌ SSL failed: {e}")

        if ssl_ok:
            print("[EMAIL] ─────────────────────────────────────────\n")
            return

        # ── Method 2: TLS port 587 — fallback ───────────────
        try:
            print("[EMAIL] Trying TLS (port 587)...")
            with smtplib.SMTP("smtp.gmail.com", 587, timeout=15) as server:
                server.ehlo()
                server.starttls()
                server.login(EMAIL_ADDRESS, EMAIL_APP_PASSWORD)
                server.send_message(msg)
            print("[EMAIL] ✅ EMAIL SENT SUCCESSFULLY via TLS (port 587)!")
            tls_ok = True
        except smtplib.SMTPAuthenticationError as e:
            print(f"[EMAIL] ❌ TLS Auth error: {e}")
            print("[EMAIL]    → App Password regenerate karo Gmail se")
            print("[EMAIL]    → https://myaccount.google.com/apppasswords")
        except Exception as e:
            print(f"[EMAIL] ❌ TLS failed: {e}")

        if not ssl_ok and not tls_ok:
            print("[EMAIL] ❌ EMAIL SENDING FAILED — SSL aur TLS dono fail ho gaye")
            print("[EMAIL]    Possible reasons:")
            print("[EMAIL]    1. App Password galat hai")
            print("[EMAIL]    2. Gmail 2-Step Verification off hai")
            print("[EMAIL]    3. Network/firewall port 465/587 block kar raha hai")
            print("[EMAIL]    4. Internet connection problem")

        print("[EMAIL] ─────────────────────────────────────────\n")

    # daemon=False — thread complete hoga chahe kuch bhi ho
    threading.Thread(target=_send, daemon=False).start()


# ═══════════════════════════════════════════════════════════════
#  Firewall — Block / Unblock (Windows + Linux)
# ═══════════════════════════════════════════════════════════════
def block_ip(ip: str) -> bool:
    if not is_valid_ip(ip):
        print(f"[!] Invalid IP — block reject: {ip}")
        return False
    try:
        if CURRENT_OS == "windows":
            rule = f"BLOCK_ATTACK_{ip}"
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 f"name={rule}", "dir=in", "action=block",
                 f"remoteip={ip}", "enable=yes"],
                capture_output=True, check=True
            )
        else:
            subprocess.run(
                ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                capture_output=True, check=True
            )
        print(f"[+] Blocked: {ip}  [OS: {CURRENT_OS}]")
        return True
    except Exception as e:
        print(f"[!] Block failed ({ip}): {e}")
        return False


def unblock_ip(ip: str) -> bool:
    if not is_valid_ip(ip):
        print(f"[!] Invalid IP — unblock reject: {ip}")
        return False
    try:
        if CURRENT_OS == "windows":
            rule = f"BLOCK_ATTACK_{ip}"
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule",
                 f"name={rule}"],
                capture_output=True, check=True
            )
        else:
            subprocess.run(
                ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                capture_output=True, check=True
            )
        print(f"[+] Unblocked: {ip}  [OS: {CURRENT_OS}]")
        return True
    except Exception as e:
        print(f"[!] Unblock failed ({ip}): {e}")
        return False


# ═══════════════════════════════════════════════════════════════
#  Routes
# ═══════════════════════════════════════════════════════════════

@app.route("/")
def login_page():
    return render_template("login.html")


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if username == "admin" and password == "admin123":
        session["logged_in"] = True
        return redirect("/dashboard")
    return "Invalid username or password", 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect("/")
    return render_template("dashboard.html")


@app.route("/stats")
def stats():
    if not session.get("logged_in"):
        return jsonify({"error": "unauthorized"}), 401

    net = get_network_stats()
    alerts, flows = read_suricata_data(50, 80)

    # Sirf APP_START_TIME ke baad ke alerts — purana eve.json data ignore
    recent_alerts  = [a for a in alerts if is_recent_alert(a, minutes=1)]
    display_alerts = [a for a in alerts if is_recent_alert(a, minutes=10)]

    overall_risk = get_overall_risk(recent_alerts)

    # Auto block DANGER IPs (validated)
    if overall_risk == "DANGER":
        for a in recent_alerts:
            sig    = str(a.get("signature", ""))
            src_ip = str(a.get("src", "")).strip()
            if _is_danger(sig) and is_valid_ip(src_ip) and src_ip not in blocked_ips:
                if block_ip(src_ip):
                    blocked_ips.add(src_ip)

    return jsonify({
        "connectivity":    net["connectivity"],
        "bandwidth":       net["bandwidth"],
        "latency":         net["latency"],
        "alerts":          display_alerts[-20:],
        "suricata_alerts": display_alerts[-20:],
        "ip_activity":     build_ip_activity(flows, recent_alerts),
        "overall_risk":    overall_risk,
        "total_alerts":    len(display_alerts),
        "blocked_ips":     list(blocked_ips),
        "newly_blocked":   get_newly_blocked(recent_alerts),
        "csrf_token":      get_csrf_token(),
    })


@app.route("/unblock", methods=["POST"])
def unblock():
    if not session.get("logged_in"):
        return jsonify({"error": "unauthorized"}), 401

    data = request.get_json(silent=True) or {}

    if not is_valid_csrf(str(data.get("csrf_token", ""))):
        return jsonify({"error": "CSRF validation failed"}), 403

    ip = str(data.get("ip", "")).strip()
    if not is_valid_ip(ip):
        return jsonify({"status": "error", "message": "Invalid IP address format"}), 400

    if ip not in blocked_ips:
        return jsonify({"status": "error", "message": "IP not blocked or already unblocked"}), 404

    if unblock_ip(ip):
        blocked_ips.discard(ip)
        return jsonify({"status": "success", "message": f"{ip} has been unblocked"})

    return jsonify({"status": "error", "message": "OS unblock command failed"}), 500


@app.route("/suricata-log")
def suricata_log_route():
    if not session.get("logged_in"):
        return jsonify({"error": "unauthorized"}), 401

    log_path = os.environ.get("SURICATA_LOG_PATH", r"D:\hackathon project 2\suricata.log")
    lines    = []
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            all_lines = f.readlines()
        for line in all_lines[-100:]:
            s = line.strip()
            if s:
                lines.append(s)
    except FileNotFoundError:
        lines = ["[INFO] suricata.log not found. Is Suricata running?"]
    except Exception as e:
        lines = [f"[ERROR] Log read error: {e}"]

    return jsonify({"lines": lines})


# ═══════════════════════════════════════════════════════════════
#  IP Reputation — AbuseIPDB
# ═══════════════════════════════════════════════════════════════
def check_ip_reputation(ip: str) -> dict:
    if not is_valid_ip(ip):
        return {"error": "Invalid IP"}

    private_prefixes = ("192.168.", "10.", "172.16.", "172.17.",
                        "172.18.", "172.19.", "172.2", "127.", "0.")
    if any(ip.startswith(p) for p in private_prefixes):
        return {
            "ip": ip,
            "abuse_score": 0,
            "total_reports": 0,
            "country": "Local",
            "isp": "Private Network",
            "domain": "N/A",
            "last_reported": "N/A",
            "categories": [],
            "is_private": True
        }

    now = datetime.now(timezone.utc)
    if ip in _reputation_cache:
        cached = _reputation_cache[ip]
        if now - cached["time"] < _CACHE_TTL:
            return cached["data"]

    try:
        response = req_lib.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={
                "Key":    ABUSEIPDB_API_KEY,
                "Accept": "application/json"
            },
            params={
                "ipAddress":    ip,
                "maxAgeInDays": "90",
                "verbose":      ""
            },
            timeout=5
        )

        if response.status_code == 200:
            d = response.json().get("data", {})
            result = {
                "ip":            ip,
                "abuse_score":   d.get("abuseConfidenceScore", 0),
                "total_reports": d.get("totalReports", 0),
                "country":       d.get("countryCode", "N/A"),
                "isp":           d.get("isp", "N/A"),
                "domain":        d.get("domain", "N/A"),
                "last_reported": d.get("lastReportedAt", "N/A"),
                "categories":    [],
                "is_private":    False
            }
            _reputation_cache[ip] = {"data": result, "time": now}
            return result

        elif response.status_code == 429:
            return {"error": "API rate limit reached (1000/day)", "ip": ip}
        else:
            return {"error": f"API error {response.status_code}", "ip": ip}

    except Exception as e:
        return {"error": f"Request failed: {str(e)}", "ip": ip}


@app.route("/reputation")
def reputation_route():
    if not session.get("logged_in"):
        return jsonify({"error": "unauthorized"}), 401

    ip = request.args.get("ip", "").strip()
    if not is_valid_ip(ip):
        return jsonify({"error": "Invalid IP address"}), 400

    data = check_ip_reputation(ip)
    return jsonify(data)


# ═══════════════════════════════════════════════════════════════
#  Helper Functions
# ═══════════════════════════════════════════════════════════════

def is_recent_alert(a: dict, minutes: int = 1) -> bool:
    try:
        t          = str(a.get("time", "")).replace("+0530", "+05:30")
        alert_time = datetime.fromisoformat(t).astimezone(timezone.utc)
        now        = datetime.now(timezone.utc)
        # App start se PEHLE ke alerts ignore karo — eve.json ka purana data
        # dashboard open hote hi false trigger na kare
        if alert_time < APP_START_TIME:
            return False
        return (now - alert_time) <= timedelta(minutes=minutes)
    except Exception:
        return False


def get_overall_risk(alerts: list) -> str:
    global email_sent, sent_email_alerts

    if not alerts:
        email_sent = False
        return "SAFE"

    now = datetime.now(timezone.utc)

    # DANGER check
    for a in reversed(alerts):
        sig      = str(a.get("signature", ""))
        time_str = str(a.get("time", ""))
        try:
            t          = time_str.replace("+0530", "+05:30")
            alert_time = datetime.fromisoformat(t).astimezone(timezone.utc)
            diff_sec   = (now - alert_time).total_seconds()
            print(f"[DEBUG] sig='{sig[:40]}' diff={diff_sec:.1f}s danger={_is_danger(sig)}")
            if (now - alert_time) <= timedelta(seconds=30) and _is_danger(sig):
                alert_id = f"{a.get('time')}-{a.get('src')}-{sig}"
                if alert_id not in sent_email_alerts:
                    # Memory leak prevention — set too bada na ho jaaye
                    if len(sent_email_alerts) >= _MAX_SENT_ALERTS:
                        sent_email_alerts.clear()
                    sent_email_alerts.add(alert_id)
                    send_email_alert(
                        "CyberDroidX — DANGER Alert Detected",
                        f"""DANGER ALERT DETECTED
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Alert    : {a.get('signature', 'N/A')}
Src IP   : {a.get('src', 'N/A')}
Dst IP   : {a.get('dst', 'N/A')}
Protocol : {a.get('protocol', 'N/A')}
Severity : {a.get('severity', 'N/A')}
Time     : {a.get('time', 'N/A')}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Action   : IP auto-blocked by CyberDroidX
"""
                    )
                email_sent = True
                return "DANGER"
        except Exception:
            continue

    # MEDIUM check
    for a in reversed(alerts):
        sig      = str(a.get("signature", ""))
        time_str = str(a.get("time", ""))
        try:
            t          = time_str.replace("+0530", "+05:30")
            alert_time = datetime.fromisoformat(t).astimezone(timezone.utc)
            if (now - alert_time) <= timedelta(seconds=60) and _is_warning(sig):
                email_sent = False
                return "MEDIUM"
        except Exception:
            continue

    email_sent = False
    return "SAFE"


def build_ip_activity(flows: list, alerts: list) -> list:
    danger_ips  = set()
    warning_ips = set()

    for a in alerts:
        sig = str(a.get("signature", ""))
        src = a.get("src", "N/A")
        if _is_danger(sig):
            danger_ips.add(src)
        elif _is_warning(sig):
            warning_ips.add(src)

    activity = []
    for f in reversed(flows):
        src      = f.get("src", "N/A")
        dst      = f.get("dst", "N/A")
        protocol = str(f.get("protocol", "N/A")).upper()

        if src in danger_ips or dst in danger_ips:
            risk, action = "DANGER", "Block this IP immediately"
        elif src in warning_ips or dst in warning_ips:
            risk, action = "MEDIUM", "Monitor this IP carefully"
        else:
            risk, action = "SAFE", "Normal network flow"

        activity.append({
            "time":     f.get("time", "N/A"),
            "src":      src,
            "dst":      dst,
            "protocol": protocol,
            "port":     f.get("dest_port", "-"),
            "risk":     risk,
            "action":   action,
        })

        if len(activity) >= 10:
            break

    return activity


def get_newly_blocked(alerts: list) -> list:
    now   = datetime.now(timezone.utc)
    newly = []
    for a in reversed(alerts):
        sig      = str(a.get("signature", ""))
        time_str = str(a.get("time", ""))
        try:
            t          = time_str.replace("+0530", "+05:30")
            alert_time = datetime.fromisoformat(t).astimezone(timezone.utc)
            if (now - alert_time) <= timedelta(seconds=30) and _is_danger(sig):
                ip = a.get("src", "")
                if is_valid_ip(ip) and ip in blocked_ips:
                    newly.append(ip)
        except Exception:
            continue
    return list(set(newly))


if __name__ == "__main__":
    app.run(debug=False, use_reloader=False)