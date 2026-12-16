"""Runner deteksi kontinu dan pengirim alert ke Loki."""

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

from detect.app import STATE_DIR, build_engine
from detect.sources import LokiSource
from intel.feed import FeedStore
from intel.lookup import ZoneDirectory
from tools.validate_alerts import check_alert, load_validator
from triage.generator import enrich_and_triage, triage_alert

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


class HealthSource(LokiSource):
    """Alert POL-07 dari sensor (job=nfw-health). Tiap baris sudah berupa alert jadi.

    Lookback dibuat 1 jam supaya alert tidak terlewat kalau runner sempat mati.
    Alert yang terbaca berulang ditahan oleh cooldown.
    """

    def __init__(self, url=LOKI_URL, lookback="1h"):
        super().__init__(url=url, query='{job="nfw-health"}', lookback=lookback)
        self.validator = load_validator()

    def read(self):
        alerts = []
        for record in self.read_lines():
            if not check_alert(record, self.validator, final=False):
                alerts.append(record)
        return alerts


def lengkapi(alerts, zones, loki_url=LOKI_URL, now=None, feed_store=None):
    """Isi ti dan triage di setiap alert. Tidak boleh ada alert yang hilang."""
    if not alerts:
        return []

    now = now or datetime.now(timezone.utc)
    try:
        snapshot = (feed_store or FeedStore()).load(now=now)
    except Exception as error:
        print(f"[WARN] Feed TI gagal dimuat: {error}")
        snapshot = None

    hasil = []
    for alert in alerts:
        try:
            hasil.append(enrich_and_triage(
                alert, snapshot=snapshot, zones=zones, loki_url=loki_url, now=now
            ))
        except Exception as error:
            # Triage wajib ada, jadi tetap dibuat walau TI gagal.
            print(f"[WARN] Enrichment {alert['id']} gagal: {error}")
            hasil.append(triage_alert(alert))
    return hasil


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
    # Lookback = jendela deteksi terpanjang di policy.yaml (POL-02: 15m), bukan 5m tetap.
    lookback = f"{engine.config.longest_window()}s"
    source = LokiSource(url=LOKI_URL, lookback=lookback)
    writer = LokiWriter(LOKI_URL)
    antrean = Antrean(STATE_DIR / "antrean-kirim.json")
    health = HealthSource(LOKI_URL)
    zones = ZoneDirectory()
    feed_store = FeedStore()

    print("Detection Engine aktif.")
    print(f"Input : {LOKI_URL} (job=zeek lookback {lookback}, job=nfw-health)")
    print(f"Output: {LOKI_URL} (job=nfw-alert, source=engine)")
    print(f"Polling setiap {POLL_INTERVAL} detik.")
    print("Tekan Ctrl+C untuk berhenti.")

    while True:
        try:
            now = datetime.now(timezone.utc)
            alerts = engine.run(source, now)
            alerts += engine.flood_filter.filter(health.read())
            antrean.tambah(lengkapi(alerts, zones, now=now, feed_store=feed_store))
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
