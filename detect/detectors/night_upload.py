"""POL-01: deteksi upload keluar tidak wajar berdasarkan P95 per host."""

import json
import os
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from math import ceil
from typing import Iterable
import ipaddress

from detect.detectors.base import from_zeek_ts, new_alert
from detect.config import Config


class NightUploadDetector:
    name = "night_upload"
    policy_id = "POL-01"

    def __init__(self, cfg: Config, state_path: Path | None = None):
        self.cfg = cfg
        # Riwayat byte keluar per host per bucket, dikumpulkan lintas panggilan process().
        # Runner hanya memberi beberapa menit log setiap polling, jadi tanpa riwayat ini
        # baseline 7 hari selalu berisi nol (temuan fase 4: baseline_p95_bytes 0.0).
        # Setiap koneksi dihitung sekali berdasarkan uid Zeek, walau terbaca di beberapa polling.
        self.state_path = Path(state_path) if state_path else None
        self.riwayat: dict[str, dict[int, int]] = defaultdict(dict)   # ip -> bucket -> byte
        self.uid_terhitung: dict[str, int] = {}                       # uid -> bucket
        self.tujuan: dict[str, dict[int, dict[str, int]]] = defaultdict(dict)  # ip -> bucket -> dst -> byte (bucket terbaru saja)
        if self.state_path and self.state_path.exists():
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            for ip, isi in data.get("riwayat", {}).items():
                self.riwayat[ip] = {int(b): int(n) for b, n in isi.items()}
            self.uid_terhitung = {u: int(b) for u, b in data.get("uid", {}).items()}
            for ip, isi in data.get("tujuan", {}).items():
                self.tujuan[ip] = {int(b): dict(d) for b, d in isi.items()}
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
                uid = str(record["uid"])
                if uid not in self.uid_terhitung:
                    self.uid_terhitung[uid] = bucket
                    self.riwayat[src_ip][bucket] = self.riwayat[src_ip].get(bucket, 0) + bytes_out
                    per_dst = self.tujuan[src_ip].setdefault(bucket, {})
                    per_dst[dst_ip] = per_dst.get(dst_ip, 0) + bytes_out

            if record.get("orig_l2_addr"):
                item["macs"].append(record["orig_l2_addr"])

        alerts = []
        jumlah_bucket = ceil(self.baseline_period / self.window)

        for src_ip, host_buckets in buckets.items():
            # Window terbaru host menjadi window yang diperiksa.
            current_bucket = max(host_buckets)
            current = host_buckets[current_bucket]
            riwayat_host = self.riwayat.get(src_ip, {})
            # Riwayat memuat byte dari polling sebelumnya di bucket yang sama; data batch ini
            # tetap dipakai kalau lebih besar (mis. record tanpa uid).
            current_bytes = max(current["bytes"], riwayat_host.get(current_bucket, 0))

            if current_bytes < self.minimum:
                continue

            # Ambil bucket historis sebelum window terbaru.
            awal_baseline = current_bucket - jumlah_bucket
            baseline = [
                max(host_buckets.get(index, {}).get("bytes", 0), riwayat_host.get(index, 0))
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

            # Tujuan terbesar di seluruh window (termasuk polling sebelumnya), bukan hanya di batch ini:
            # kalau tidak, koneksi kecil berikutnya di window yang sama menjadi "tujuan" alert baru.
            semua_tujuan = dict(self.tujuan.get(src_ip, {}).get(current_bucket, {}))
            for d, n in current["destinations"].items():
                semua_tujuan[d] = max(semua_tujuan.get(d, 0), n)
            dst_ip = max(semua_tujuan, key=semua_tujuan.get)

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

        self._rapikan_dan_simpan(jumlah_bucket)
        return alerts

    def _rapikan_dan_simpan(self, jumlah_bucket: int) -> None:
        """Buang riwayat yang lebih tua dari baseline_period dan uid yang sudah lewat."""
        semua = [b for isi in self.riwayat.values() for b in isi]
        if semua:
            terbaru = max(semua)
            for ip in list(self.riwayat):
                self.riwayat[ip] = {b: n for b, n in self.riwayat[ip].items() if b >= terbaru - jumlah_bucket}
                if not self.riwayat[ip]:
                    del self.riwayat[ip]
            # uid cukup diingat 3 bucket: koneksi tidak terbaca lagi setelah keluar dari lookback runner
            self.uid_terhitung = {u: b for u, b in self.uid_terhitung.items() if b >= terbaru - 3}
            for ip in list(self.tujuan):
                self.tujuan[ip] = {b: d for b, d in self.tujuan[ip].items() if b >= terbaru - 3}
                if not self.tujuan[ip]:
                    del self.tujuan[ip]
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        sementara = self.state_path.with_suffix(".tmp")
        sementara.write_text(json.dumps({"riwayat": self.riwayat, "uid": self.uid_terhitung,
                                         "tujuan": self.tujuan}), encoding="utf-8")
        os.replace(sementara, self.state_path)
