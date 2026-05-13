import psutil
import subprocess
import time
import platform

_last_bytes = psutil.net_io_counters().bytes_sent + psutil.net_io_counters().bytes_recv
_last_time = time.time()


def get_network_stats():
    global _last_bytes, _last_time

    now = time.time()
    counters = psutil.net_io_counters()
    current_bytes = counters.bytes_sent + counters.bytes_recv

    time_diff = max(now - _last_time, 1)
    bandwidth = round((current_bytes - _last_bytes) / 1024 / time_diff, 2)

    _last_bytes = current_bytes
    _last_time = now

    latency = get_latency()

    return {
        "connectivity": 100 if latency > 0 else 0,
        "bandwidth": bandwidth,
        "latency": latency
    }


def get_latency():
    try:
        is_windows = platform.system().lower() == "windows"
        flag = "-n" if is_windows else "-c"

        result = subprocess.run(
            ["ping", flag, "1", "8.8.8.8"],
            capture_output=True,
            text=True,
            timeout=3
        )

        output = result.stdout

        if "time=" in output:
            part = output.split("time=")[1].split("ms")[0]
            return round(float(part.replace("<", "").strip()), 2)

        return 0

    except Exception:
        return 0