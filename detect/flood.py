"""Anti-banjir alert: agregasi + cooldown, memakai alerting di policy.yaml.

Kunci sebuah alert = (policy_id, src_ip, dst_ip); POL-07 ditambah nama komponen.
1. Agregasi: alert berkunci sama yang jatuh di jendela aggregate_window yang sama
   digabung jadi satu (skor tertinggi dipertahankan, jumlah yang digabung dicatat).
2. Cooldown: setelah sebuah kunci dilaporkan, kunci yang sama tidak dilaporkan lagi
   selama cooldown. Dihitung dari waktu kejadian (field ts alert), bukan jam dinding,
   jadi hasilnya sama saat replay dan saat live.
State cooldown disimpan ke file JSON, supaya engine yang restart tidak mengulang alert lama.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from detect.config import parse_duration


def _epoch(iso: str) -> float:
    """'2026-12-14T10:00:00Z' -> epoch detik."""
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def _kunci(alert: dict) -> str:
    kunci = f"{alert['policy_id']}|{alert['src_ip']}|{alert['dst_ip']}"
    if alert["policy_id"] == "POL-07":
        # POL-07 tidak punya IP: bedakan per komponen, supaya "Zeek mati"
        # tidak menutupi "Suricata mati".
        kunci += f"|{alert['evidence']['metrics'].get('component')}"
    return kunci


class FloodFilter:
    def __init__(self, aggregate_window: int, cooldown: int, state_path=None):
        self.aggregate_window = aggregate_window   # detik
        self.cooldown = cooldown                   # detik
        self.state_path = Path(state_path) if state_path else None
        self.terakhir: dict[str, float] = {}       # kunci -> epoch alert terakhir yang dilaporkan
        self.ditekan = 0                           # total alert yang dibuang cooldown
        if self.state_path and self.state_path.exists():
            self.terakhir = json.loads(self.state_path.read_text(encoding="utf-8"))

    @classmethod
    def from_config(cls, cfg, state_path=None):
        a = cfg.policy["alerting"]
        return cls(parse_duration(a["aggregate_window"]), parse_duration(a["cooldown"]), state_path)

    def filter(self, alerts: list[dict]) -> list[dict]:
        # 1. agregasi: kelompokkan per (kunci, nomor jendela)
        kelompok: dict[tuple, list[dict]] = {}
        for a in alerts:
            nomor = int(_epoch(a["ts"]) // self.aggregate_window)
            kelompok.setdefault((_kunci(a), nomor), []).append(a)

        wakil = []
        for daftar in kelompok.values():
            terbaik = max(daftar, key=lambda a: a["score"])
            if len(daftar) > 1:
                # salin supaya alert asli dari detektor tidak berubah
                terbaik = {**terbaik, "evidence": {**terbaik["evidence"],
                           "metrics": {**terbaik["evidence"]["metrics"], "merged_count": len(daftar)}}}
            wakil.append(terbaik)

        # 2. cooldown: proses menurut waktu kejadian
        keluar = []
        for a in sorted(wakil, key=lambda a: a["ts"]):
            k, t = _kunci(a), _epoch(a["ts"])
            if k in self.terakhir and t - self.terakhir[k] < self.cooldown:
                self.ditekan += 1
                continue
            self.terakhir[k] = t
            keluar.append(a)

        self._simpan()
        return keluar

    def _simpan(self):
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        sementara = self.state_path.with_suffix(".tmp")
        sementara.write_text(json.dumps(self.terakhir), encoding="utf-8")
        os.replace(sementara, self.state_path)   # ganti atomik: file state tidak pernah setengah tertulis
