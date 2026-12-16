"""Runner deteksi kontinu dan pengirim alert ke Loki."""

import json
import os
import time
from datetime import datetime
from pathlib import Path

import requests

from detect.app import STATE_DIR, build_engine
from detect.sources import LokiSource

LOKI_URL = os.environ.get("NFW_LOKI_URL", "http://10.50.0.5:3100")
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
                    "source": "engine",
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


class Antrean:
    """Alert yang belum berhasil terkirim, disimpan ke file.

    Cooldown sudah mencatat alert sebelum dikirim, jadi tanpa antrean ini
    alert akan hilang kalau Loki sedang mati.
    """

    def __init__(self, path):
        self.path = Path(path)
        self.isi = []
        if self.path.exists():
            self.isi = json.loads(self.path.read_text(encoding="utf-8"))

    def tambah(self, alerts):
        if alerts:
            self.isi.extend(alerts)
            self._simpan()

    def kirim(self, writer):
        if not self.isi:
            return []
        writer.write(self.isi)  # kalau gagal, isi antrean tetap ada
        terkirim, self.isi = self.isi, []
        self._simpan()
        return terkirim

    def _simpan(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        sementara = self.path.with_suffix(".tmp")
        sementara.write_text(json.dumps(self.isi), encoding="utf-8")
        os.replace(sementara, self.path)


def main():
    engine = build_engine()
    source = LokiSource(url=LOKI_URL)
    writer = LokiWriter(LOKI_URL)
    antrean = Antrean(STATE_DIR / "antrean-kirim.json")

    print("Detection Engine aktif.")
    print(f"Input : {LOKI_URL} (job=zeek)")
    print(f"Output: {LOKI_URL} (job=nfw-alert, source=engine)")
    print(f"Polling setiap {POLL_INTERVAL} detik.")
    print("Tekan Ctrl+C untuk berhenti.")

    while True:
        try:
            now = datetime.now().astimezone()
            antrean.tambah(engine.run(source, now))
            terkirim = antrean.kirim(writer)

            if terkirim:
                print(f"[ALERT] {len(terkirim)} alert berhasil dikirim ke Loki.")
                for alert in terkirim:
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
