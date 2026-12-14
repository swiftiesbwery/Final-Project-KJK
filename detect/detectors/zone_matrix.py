"""POL-05: alur antar-zona di luar matriks zones.yaml#allowed_flows.

Matriks yang sama dipakai firewall router (lab/fw/gen-rtr-fw.py), jadi detektor dan
firewall tidak mungkin berbeda pendapat soal alur mana yang boleh.

- Alur di dalam satu zona tidak dinilai (matriks hanya mengatur antar-zona).
- Multicast, broadcast, dan IPv6 diabaikan (bukan alur antar-zona di lab; skema alert hanya IPv4).
- Percobaan yang diblok firewall (koneksi tidak pernah tersambung, mis. S0/REJ) tetap
  dilaporkan kalau count_blocked_attempts true, dengan skor lebih rendah: firewall bekerja.
  Pelanggaran yang TERSAMBUNG berarti ada celah (mis. firewall masih mode audit).
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import datetime
from typing import Iterable

from detect.config import Config
from detect.detectors.base import from_zeek_ts, new_alert

MAKS_UID = 20
# conn_state Zeek yang berarti koneksi TIDAK pernah tersambung (tidak ada jabat tangan lengkap)
TIDAK_TERSAMBUNG = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"}


class ZoneMatrixDetector:
    name = "zone_matrix"
    policy_id = "POL-05"

    def __init__(self, cfg: Config):
        self.cfg = cfg
        params = cfg.params(self.policy_id)
        self.hitung_yang_diblok = bool(params.get("count_blocked_attempts", True))
        self.izin = []
        for i, fl in enumerate(cfg.zones.get("allowed_flows") or [], 1):
            proto = fl["proto"]
            if proto not in ("tcp", "udp", "icmp", "any"):
                raise ValueError(f"allowed_flows ke-{i}: proto '{proto}' tidak dikenal")
            self.izin.append((fl["from"], fl["to"], proto, frozenset(int(p) for p in fl.get("ports") or [])))

    def diizinkan(self, src_zone: str, dst_zone: str, proto: str, port: int | None) -> bool:
        for z_dari, z_ke, p, ports in self.izin:
            if z_dari != src_zone or z_ke != dst_zone:
                continue
            if p not in ("any", proto):
                continue
            if proto == "icmp" or not ports or port in ports:
                return True
        return False

    @staticmethod
    def _bukan_alur(ip) -> bool:
        # Skema alert hanya menerima IPv4; lab juga hanya memakai IPv4.
        return (ip.version != 4 or ip.is_multicast or ip.is_unspecified
                or ip == ipaddress.ip_address("255.255.255.255"))

    def process(self, records: Iterable[dict], now: datetime) -> list[dict]:
        if now.tzinfo is None:
            raise ValueError("now harus timezone-aware")

        grup = defaultdict(lambda: {"uids": [], "ts": [], "koneksi": 0, "tersambung": 0,
                                    "byte_keluar": 0, "states": set()})
        for r in records:
            if r.get("_log") not in (None, "conn"):
                continue
            try:
                src = ipaddress.ip_address(r["id.orig_h"])
                dst = ipaddress.ip_address(r["id.resp_h"])
                proto = str(r["proto"]).lower()
                ts = float(r["ts"])
                port = int(r["id.resp_p"]) if proto in ("tcp", "udp") else None
            except (KeyError, TypeError, ValueError):
                continue
            if self._bukan_alur(src) or self._bukan_alur(dst):
                continue
            z_src, z_dst = self.cfg.zone_of(str(src)), self.cfg.zone_of(str(dst))
            if z_src == z_dst or self.diizinkan(z_src, z_dst, proto, port):
                continue
            state = r.get("conn_state", "")
            tersambung = state not in TIDAK_TERSAMBUNG
            if not tersambung and not self.hitung_yang_diblok:
                continue
            g = grup[(str(src), str(dst), proto, port, z_src, z_dst)]
            g["koneksi"] += 1
            g["tersambung"] += int(tersambung)
            g["byte_keluar"] += int(r.get("orig_bytes") or 0)
            g["ts"].append(ts)
            g["states"].add(state or "?")
            if r.get("uid") and len(g["uids"]) < MAKS_UID:
                g["uids"].append(r["uid"])

        kebijakan = self.cfg.policy["policies"][self.policy_id]
        severity = kebijakan.get("severity", {}).get("default", "high")
        alerts = []
        for (src, dst, proto, port, z_src, z_dst), g in grup.items():
            lolos = g["tersambung"] > 0
            zona_skor = max(self.cfg.sensitivity(z_src), self.cfg.sensitivity(z_dst)) * 10
            skor = min(100, (60 if lolos else 35) + zona_skor)
            tujuan = f"{dst}:{port}/{proto}" if port is not None else f"{dst}/{proto}"
            status = (f"{g['tersambung']} TERSAMBUNG (firewall tidak menahan)" if lolos
                      else "tidak ada yang tersambung (diblok firewall atau port tertutup)")
            alerts.append(new_alert(
                detector=self,
                ts=from_zeek_ts(min(g["ts"])),
                severity=severity if lolos else "medium",
                score=skor,
                summary=(f"Alur {z_src} -> {z_dst} tidak ada di matriks zona: {src} -> {tujuan}, "
                         f"{g['koneksi']} koneksi, {status}.")[:300],
                src_ip=src,
                dst_ip=dst,
                src_zone=z_src,
                dst_zone=z_dst,
                window_start=from_zeek_ts(min(g["ts"])),
                window_end=from_zeek_ts(max(g["ts"])),
                zeek_uids=g["uids"],
                metrics={"proto": proto, "dst_port": port, "connections": g["koneksi"],
                         "established": g["tersambung"], "blocked": g["koneksi"] - g["tersambung"],
                         "orig_bytes": g["byte_keluar"], "conn_states": sorted(g["states"])},
                attack=kebijakan.get("attack", []),
            ))
        return alerts
