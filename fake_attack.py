import json, sys
from datetime import datetime, timezone, timedelta


def now_str():
    ist = datetime.now(timezone.utc) + timedelta(hours=5, minutes=30)
    return ist.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0530"


def inject(signature, category, severity, src, dst, proto, dest_port, count):
    lines = []
    for _ in range(count):
        lines.append(json.dumps({
            "timestamp": now_str(),
            "event_type": "alert",
            "src_ip": src, "src_port": 54321,
            "dest_ip": dst, "dest_port": dest_port,
            "proto": proto,
            "alert": {"signature": signature, "category": category, "severity": severity}
        }))
    lines.append(json.dumps({
        "timestamp": now_str(),
        "event_type": "flow",
        "src_ip": src, "src_port": 54321,
        "dest_ip": dst, "dest_port": dest_port,
        "proto": proto,
        "flow": {"state": "closed"}
    }))
    with open("eve.json", "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[+] {count} alerts injected: '{signature}'")
    print(f"[+] Dashboard will update in 2-3 seconds")


arg = sys.argv[1].lower() if len(sys.argv) > 1 else "flood"

if arg == "clear":
    open("eve.json", "w").close()
    print("[+] eve.json cleared!")

elif arg == "icmp":
    print("\n=== ICMP FLOOD ATTACK DEMO ===")
    inject("ICMP Flood Attack Detected", "Denial of Service", 1,
           "192.168.1.200", "10.0.0.1", "ICMP", 0, 6)
    print("[!] Dashboard should show DANGER now!")

elif arg == "scan":
    print("\n=== PORT SCAN DEMO ===")
    inject("Possible SYN Scan Detected", "Network Scan", 2,
           "192.168.1.150", "10.0.0.1", "TCP", 22, 5)
    print("[!] Alert will show but risk stays SAFE")

else:
    print("\n=== SYN FLOOD ATTACK DEMO ===")
    inject("SYN Flood Attack Detected", "Denial of Service", 1,
          "106.207.208.28" , "10.0.0.1", "TCP", 80, 1)
    print("[!] Dashboard should show DANGER + alert sound!")