from flask import Flask, jsonify, render_template, request, redirect, session
from datetime import datetime, timezone, timedelta
import subprocess
import json
import smtplib
import threading
from email.mime.text import MIMEText

from monitor import get_network_stats
from suricata_reader import read_suricata_data


app = Flask(__name__)
app.secret_key = "cyberdroidx_secret_key"

APP_START_TIME = datetime.now(timezone.utc)

# Email Config
EMAIL_ADDRESS = "rajeshmodi9145@gmail.com"
EMAIL_APP_PASSWORD = "pcjepdqljxmbypbx"
TO_EMAIL = "rajeshmodi9145@gmail.com"

email_sent = False
sent_email_alerts = set()
blocked_ips = set()


def send_email_alert(subject, body):
    def _send():
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = EMAIL_ADDRESS
        msg["To"] = TO_EMAIL

        try:
            with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
                server.login(EMAIL_ADDRESS, EMAIL_APP_PASSWORD)
                server.send_message(msg)

            print("Email alert sent")

        except Exception as e:
            print("Email error:", e)

    thread = threading.Thread(target=_send)
    thread.daemon = True
    thread.start()


@app.route("/")
def login_page():
    return render_template("login.html")


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")

    if username == "admin" and password == "admin123":
        session["logged_in"] = True
        return redirect("/dashboard")

    return "Invalid username or password"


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

    # Risk ke liye sirf last 1 minute ke alerts
    recent_alerts = [a for a in alerts if is_recent_alert(a, minutes=1)]

    # Display ke liye last 10 minute ke alerts
    display_alerts = [a for a in alerts if is_recent_alert(a, minutes=10)]

    overall_risk = get_overall_risk(recent_alerts)

    # Auto block danger IP
    if overall_risk == "DANGER":
        for a in recent_alerts:
            signature = str(a.get("signature", "")).lower()

            if "syn flood attack detected" in signature or "icmp flood attack detected" in signature:
                src_ip = a.get("src", "")

                if src_ip and src_ip not in blocked_ips:
                    success = block_ip(src_ip)

                    if success:
                        blocked_ips.add(src_ip)

    return jsonify({
        "connectivity": net["connectivity"],
        "bandwidth": net["bandwidth"],
        "latency": net["latency"],
        "alerts": display_alerts[-20:],
        "suricata_alerts": display_alerts[-20:],
        "ip_activity": build_ip_activity(flows, recent_alerts),
        "overall_risk": overall_risk,
        "total_alerts": len(display_alerts),
        "blocked_ips": list(blocked_ips),
        "newly_blocked": get_newly_blocked(recent_alerts)
    })


@app.route("/unblock", methods=["POST"])
def unblock():
    if not session.get("logged_in"):
        return jsonify({"error": "unauthorized"}), 401

    data = request.get_json()
    ip = data.get("ip", "")

    if ip and ip in blocked_ips:
        success = unblock_ip(ip)

        if success:
            blocked_ips.discard(ip)
            return jsonify({
                "status": "success",
                "message": f"{ip} has been unblocked"
            })

    return jsonify({
        "status": "error",
        "message": "IP not found or already unblocked"
    })


def block_ip(ip):
    try:
        rule_name = f"BLOCK_ATTACK_{ip}"

        subprocess.run([
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
            "enable=yes"
        ], capture_output=True, check=True)

        print(f"[+] IP Blocked: {ip}")
        return True

    except Exception as e:
        print(f"[!] Block failed for {ip}: {e}")
        return False


def unblock_ip(ip):
    try:
        rule_name = f"BLOCK_ATTACK_{ip}"

        subprocess.run([
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={rule_name}"
        ], capture_output=True, check=True)

        print(f"[+] IP Unblocked: {ip}")
        return True

    except Exception as e:
        print(f"[!] Unblock failed for {ip}: {e}")
        return False


def get_newly_blocked(alerts):
    now = datetime.now(timezone.utc)
    newly = []

    for a in reversed(alerts):
        signature = str(a.get("signature", "")).lower()
        time_str = str(a.get("time", ""))

        try:
            fixed_time = time_str.replace("+0530", "+05:30")
            alert_time = datetime.fromisoformat(fixed_time).astimezone(timezone.utc)
            age = now - alert_time

            if age <= timedelta(seconds=30):
                if "syn flood attack detected" in signature or "icmp flood attack detected" in signature:
                    ip = a.get("src", "")

                    if ip and ip in blocked_ips:
                        newly.append(ip)

        except Exception:
            continue

    return list(set(newly))


def is_recent_alert(a, minutes=1):
    try:
        t = str(a.get("time", "")).replace("+0530", "+05:30")
        alert_time = datetime.fromisoformat(t).astimezone(timezone.utc)
        age = datetime.now(timezone.utc) - alert_time
        return age <= timedelta(minutes=minutes)

    except Exception:
        return False


def build_ip_activity(flows, alerts):
    danger_ips = set()

    for a in alerts:
        signature = str(a.get("signature", "")).lower()
        src = a.get("src", "N/A")

        if "syn flood attack detected" in signature or "icmp flood attack detected" in signature:
            danger_ips.add(src)

    activity = []

    for f in reversed(flows):
        src = f.get("src", "N/A")
        dst = f.get("dst", "N/A")
        protocol = str(f.get("protocol", "N/A")).upper()

        if src in danger_ips or dst in danger_ips:
            risk = "DANGER"
            action = "Block this IP immediately"
        else:
            risk = "SAFE"
            action = "Normal network flow"

        activity.append({
            "time": f.get("time", "N/A"),
            "src": src,
            "dst": dst,
            "protocol": protocol,
            "port": f.get("dest_port", "-"),
            "risk": risk,
            "action": action
        })

        if len(activity) >= 10:
            break

    return activity


def get_overall_risk(alerts):
    global email_sent, sent_email_alerts

    if not alerts:
        email_sent = False
        return "SAFE"

    now = datetime.now(timezone.utc)

    for a in reversed(alerts):
        signature = str(a.get("signature", "")).lower()
        time_str = str(a.get("time", ""))

        try:
            fixed_time = time_str.replace("+0530", "+05:30")
            alert_time = datetime.fromisoformat(fixed_time).astimezone(timezone.utc)
            age = now - alert_time

            if age <= timedelta(seconds=30):
                if "syn flood attack detected" in signature or "icmp flood attack detected" in signature:

                    alert_id = f"{a.get('time')}-{a.get('src')}-{a.get('dst')}-{a.get('signature')}"

                    if alert_id not in sent_email_alerts:
                        sent_email_alerts.add(alert_id)

                        send_email_alert(
                            "IDS Alert: Danger Detected",
                            f"""DANGER ALERT DETECTED

Alert: {a.get("signature", "N/A")}
Source IP: {a.get("src", "N/A")}
Destination IP: {a.get("dst", "N/A")}
Protocol: {a.get("protocol", "N/A")}
Severity: {a.get("severity", "N/A")}

Suggested Action: Block this IP
"""
                        )

                    email_sent = True
                    return "DANGER"

        except Exception:
            continue

    email_sent = False
    return "SAFE"


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)