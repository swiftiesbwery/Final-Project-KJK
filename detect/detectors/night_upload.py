"""POL-01: deteksi upload keluar tidak wajar berdasarkan P95 per host."""

from collections import defaultdict
from datetime import datetime, timezone
from math import ceil
from typing import Iterable
import ipaddress

from detect.detectors.base import from_zeek_ts, new_alert
from detect.config import Config


class NightUploadDetector:
    name = "night_upload"
    policy_id = "POL-01"

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.params = cfg.params(self.policy_id)
        self.window = cfg.seconds(self.policy_id, "window")
        self.baseline_period = cfg.seconds(self.policy_id, "baseline_period")
        self.factor = float(self.params["factor_over_baseline"])
        self.minimum = int(self.params["min_bytes_out_bytes"])

    @staticmethod
    def _p95(values: list[int]) -> float:
        """Persentil 95 dengan interpolasi linear."""
        if not values:
            return 0.0

        data = sorted(values)
        posisi = 0.95 * (len(data) - 1)
        bawah = int(posisi)
        atas = min(bawah + 1, len(data) - 1)
        pecahan = posisi - bawah

        return data[bawah] * (1 - pecahan) + data[atas] * pecahan

    def process(self, records: Iterable[dict], now: datetime) -> list[dict]:
        if now.tzinfo is None:
            raise ValueError("now harus timezone-aware")

        # host -> bucket waktu -> data agregasi
        buckets = defaultdict(lambda: defaultdict(lambda: {
            "bytes": 0,
            "destinations": defaultdict(int),
            "uids": [],
            "macs": [],
            "timestamps": [],
        }))

        for record in records:
            if record.get("_log") not in (None, "conn"):
                continue

            try:
                ts = float(record["ts"])
                src_ip = str(record["id.orig_h"])
                dst_ip = str(record["id.resp_h"])
                bytes_out = int(record["orig_bytes"])
                ipaddress.ip_address(src_ip)
                ipaddress.ip_address(dst_ip)
            except (KeyError, TypeError, ValueError, OverflowError):
                continue

            if bytes_out < 0:
                continue

            # Hanya koneksi dari host non-internet menuju internet.
            try:
                src_zone = self.cfg.zone_of(src_ip)
                dst_zone = self.cfg.zone_of(dst_ip)
            except ValueError:
                continue

            if src_zone == "internet" or dst_zone != "internet":
                continue

            bucket = int(ts // self.window)
            item = buckets[src_ip][bucket]

            item["bytes"] += bytes_out
            item["destinations"][dst_ip] += bytes_out
            item["timestamps"].append(ts)

            if record.get("uid"):
                item["uids"].append(record["uid"])

            if record.get("orig_l2_addr"):
                item["macs"].append(record["orig_l2_addr"])

        alerts = []
        jumlah_bucket = ceil(self.baseline_period / self.window)

        for src_ip, host_buckets in buckets.items():
            # Window terbaru host menjadi window yang diperiksa.
            current_bucket = max(host_buckets)
            current = host_buckets[current_bucket]
            current_bytes = current["bytes"]

            if current_bytes < self.minimum:
                continue

            # Ambil bucket historis sebelum window terbaru.
            awal_baseline = current_bucket - jumlah_bucket
            baseline = [
                host_buckets.get(index, {}).get("bytes", 0)
                for index in range(awal_baseline, current_bucket)
            ]

            baseline_p95 = self._p95(baseline)

            if current_bytes <= self.factor * baseline_p95:
                continue

            event_ts = from_zeek_ts(max(current["timestamps"]))
            window_start = from_zeek_ts(current_bucket * self.window)
            window_end = from_zeek_ts((current_bucket + 1) * self.window)

            severity = (
                "high" if self.cfg.is_night(event_ts) else "medium"
            )

            dst_ip = max(
                current["destinations"],
                key=current["destinations"].get,
            )

            src_mac = current["macs"][0] if current["macs"] else None

            src_zone = self.cfg.zone_of(src_ip)
            dst_zone = self.cfg.zone_of(dst_ip)

            anomaly_ratio = current_bytes / max(
                baseline_p95 * self.factor, 1
            )
            anomaly_score = min(50, 30 + anomaly_ratio * 5)
            zone_score = max(
                self.cfg.sensitivity(src_zone),
                self.cfg.sensitivity(dst_zone),
            ) * 10
            risk_score = min(100, round(anomaly_score + zone_score))

            alerts.append(new_alert(
                detector=self,
                ts=event_ts,
                severity=severity,
                score=risk_score,
                summary=(
                    f"Upload keluar tidak wajar dari {src_ip}: "
                    f"{current_bytes} byte dalam window 10 menit, "
                    f"melebihi {self.factor:g}x P95 baseline host "
                    f"({baseline_p95:.0f} byte)."
                ),
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_zone=self.cfg.zone_of(src_ip),
                dst_zone=self.cfg.zone_of(dst_ip),
                window_start=window_start,
                window_end=window_end,
                zeek_uids=current["uids"],
                metrics={
                    "bytes_out": current_bytes,
                    "baseline_p95_bytes": round(baseline_p95, 2),
                    "factor_over_baseline": self.factor,
                    "min_bytes_out_bytes": self.minimum,
                    "window_seconds": self.window,
                    "baseline_period_seconds": self.baseline_period,
                    "baseline_windows": jumlah_bucket,
                },
                attack=self.cfg.policy["policies"][self.policy_id].get(
                    "attack", []
                ),
                src_mac=src_mac,
            ))

        return alerts
