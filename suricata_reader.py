import json


def read_suricata_data(limit_alerts=50, limit_flows=50):
    alerts = []
    flows = []

    try:
        with open("eve.json", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                try:
                    data = json.loads(line)
                    event_type = data.get("event_type")

                    if event_type == "alert":
                        alert_data = data.get("alert", {})
                        alerts.append({
                            "time": data.get("timestamp", "N/A"),
                            "src": data.get("src_ip", "N/A"),
                            "dst": data.get("dest_ip", "N/A"),
                            "protocol": data.get("proto", "N/A"),
                            "src_port": data.get("src_port", "-"),
                            "dest_port": data.get("dest_port", "-"),
                            "signature": alert_data.get("signature", "Unknown IDS Alert"),
                            "category": alert_data.get("category", "N/A"),
                            "severity": alert_data.get("severity", "N/A")
                        })

                    elif event_type == "flow":
                        flows.append({
                            "time": data.get("timestamp", "N/A"),
                            "src": data.get("src_ip", "N/A"),
                            "dst": data.get("dest_ip", "N/A"),
                            "protocol": data.get("proto", "N/A"),
                            "src_port": data.get("src_port", "-"),
                            "dest_port": data.get("dest_port", "-"),
                            "state": data.get("flow", {}).get("state", "N/A")
                        })

                except Exception:
                    continue

    except FileNotFoundError:
        return [], []

    return alerts[-limit_alerts:], flows[-limit_flows:]