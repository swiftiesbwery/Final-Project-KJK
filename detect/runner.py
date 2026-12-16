"""Runner deteksi kontinu dan pengirim alert ke Loki."""

import json
import time
from datetime import datetime

import requests

from detect.app import build_engine
from detect.sources import LokiSource

LOKI_URL = "http://10.50.0.5:3100"
POLL_INTERVAL = 30


class LokiWriter:
    def __init__(self, url=LOKI_URL):
        self.url = url.rstrip("/")
        self.session = requests.Session()

    def write(self, alerts):
        if not alerts:
            return 0

        streams = []

        for alert in alerts:
            timestamp = datetime.fromisoformat(
                alert["ts"].replace("Z", "+00:00")
            )
            timestamp_ns = str(int(timestamp.timestamp() * 1_000_000_000))

            streams.append({
                "stream": {
                    "job": "nfw-alert",
                    "policy_id": alert["policy_id"],
                    "detector": alert["detector"],
                    "severity": alert["severity"],
                },
                "values": [[
                    timestamp_ns,
                    json.dumps(alert, separators=(",", ":")),
                ]],
            })

        response = self.session.post(
            f"{self.url}/loki/api/v1/push",
            json={"streams": streams},
            timeout=10,
        )
        response.raise_for_status()
        return len(streams)


def main():
    engine = build_engine()
    source = LokiSource()
    writer = LokiWriter()

    print("Detection Engine aktif.")
    print(f"Input : {LOKI_URL} (job=zeek)")
    print(f"Output: {LOKI_URL} (job=nfw-alert)")
    print(f"Polling setiap {POLL_INTERVAL} detik.")
    print("Tekan Ctrl+C untuk berhenti.")

    while True:
        try:
            now = datetime.now().astimezone()
            alerts = engine.run(source, now)

            if alerts:
                sent = writer.write(alerts)
                print(f"[ALERT] {sent} alert berhasil dikirim ke Loki.")
                for alert in alerts:
                    print(
                        f"{alert['policy_id']} | "
                        f"{alert['severity']} | "
                        f"{alert['src_ip']} -> {alert['dst_ip']}"
                    )
            else:
                print("[INFO] Tidak ada alert baru.")

        except Exception as error:
            print(f"[ERROR] {type(error).__name__}: {error}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nDetection Engine dihentikan.")
