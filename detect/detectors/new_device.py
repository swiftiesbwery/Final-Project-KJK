"""POL-04: perangkat baru di zona (kartu New device).

Perangkat dikenali dari pasangan (MAC pengirim, zona IP-nya), diambil dari field
`orig_l2_addr` di conn.log (Zeek mac-logging). Hanya sisi pengirim (orig) yang dipakai:
MAC sisi penerima selalu MAC gateway, karena sensor menyalin paket saat masuk router.

Perangkat yang tidak ada di policy/devices.yaml dilaporkan SEKALI. Perangkat yang sudah
pernah dilaporkan disimpan di file state (kalau diberikan), supaya restart engine tidak
mengulang alert yang sama. Perangkat dari zona internet diabaikan: MAC-nya selalu MAC
router edge, jadi tidak menunjukkan perangkat apa pun.
"""

from __future__ import annotations

import ipaddress
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Iterable

import yaml

from detect.config import ROOT, Config
from detect.detectors.base import from_zeek_ts, new_alert

MAKS_UID = 20


def _mac(teks) -> str | None:
    if not isinstance(teks, str):
        return None
    teks = teks.strip().lower()
    bagian = teks.split(":")
    if len(bagian) != 6 or not all(len(b) == 2 for b in bagian):
        return None
    try:
        int(teks.replace(":", ""), 16)
    except ValueError:
        return None
    return teks


class NewDeviceDetector:
    name = "new_device"
    policy_id = "POL-04"

    def __init__(self, cfg: Config, devices_path: Path | None = None, state_path: Path | None = None):
        self.cfg = cfg
        params = cfg.params(self.policy_id)
        path = devices_path or ROOT / params.get("known_devices_file", "policy/devices.yaml")
        with open(path, encoding="utf-8") as f:
            daftar = (yaml.safe_load(f) or {}).get("devices") or []
        self.dikenal = {(_mac(d["mac"]), d["zone"]) for d in daftar}
        if (None, None) in self.dikenal or any(m is None for m, _ in self.dikenal):
            raise ValueError(f"{path}: ada MAC yang formatnya salah")

        self.state_path = Path(state_path) if state_path else None
        self.sudah_dilaporkan: dict[str, float] = {}   # "mac|zona" -> ts pertama terlihat
        if self.state_path and self.state_path.exists():
            self.sudah_dilaporkan = json.loads(self.state_path.read_text(encoding="utf-8"))

    def process(self, records: Iterable[dict], now: datetime) -> list[dict]:
        if now.tzinfo is None:
            raise ValueError("now harus timezone-aware")

        temuan: dict[tuple[str, str], dict] = {}
        for r in records:
            if r.get("_log") not in (None, "conn"):
                continue
            mac = _mac(r.get("orig_l2_addr"))
            try:
                ip = ipaddress.ip_address(r["id.orig_h"])
                ts = float(r["ts"])
            except (KeyError, TypeError, ValueError):
                continue
            # Skema alert hanya menerima IPv4; lab juga hanya memakai IPv4.
            # IPv6 (termasuk link-local fe80::, ignore_ipv6_link_local) tidak dinilai.
            if mac is None or ip.version != 4 or ip.is_multicast or ip.is_unspecified:
                continue
            zona = self.cfg.zone_of(str(ip))
            if zona == self.cfg.zones.get("default_public_zone", "internet"):
                continue
            kunci = (mac, zona)
            if kunci in self.dikenal or f"{mac}|{zona}" in self.sudah_dilaporkan:
                continue
            t = temuan.setdefault(kunci, {"ips": set(), "uids": [], "pertama": ts, "terakhir": ts,
                                          "koneksi": 0, "tujuan": set()})
            t["ips"].add(str(ip))
            t["koneksi"] += 1
            t["pertama"] = min(t["pertama"], ts)
            t["terakhir"] = max(t["terakhir"], ts)
            if r.get("id.resp_h"):
                t["tujuan"].add(str(r["id.resp_h"]))
            if r.get("uid") and len(t["uids"]) < MAKS_UID:
                t["uids"].append(r["uid"])

        kebijakan = self.cfg.policy["policies"][self.policy_id]
        severity = kebijakan.get("severity", {}).get("default", "medium")
        alerts = []
        for (mac, zona), t in sorted(temuan.items(), key=lambda kv: kv[1]["pertama"]):
            ip = sorted(t["ips"])[0]
            skor = min(100, 40 + self.cfg.sensitivity(zona) * 15)
            alerts.append(new_alert(
                detector=self,
                ts=from_zeek_ts(t["pertama"]),
                severity=severity,
                score=skor,
                summary=(f"Perangkat baru di zona {zona}: MAC {mac} (IP {', '.join(sorted(t['ips'])[:3])}), "
                         f"{t['koneksi']} koneksi ke {len(t['tujuan'])} tujuan.")[:300],
                src_ip=ip,
                dst_ip=None,
                src_zone=zona,
                dst_zone=zona,
                window_start=from_zeek_ts(t["pertama"]),
                window_end=from_zeek_ts(t["terakhir"]),
                zeek_uids=t["uids"],
                metrics={"mac": mac, "ips": sorted(t["ips"])[:MAKS_UID], "connections": t["koneksi"],
                         "destinations": sorted(t["tujuan"])[:MAKS_UID]},
                attack=kebijakan.get("attack", []),
                src_mac=mac,
            ))
            self.sudah_dilaporkan[f"{mac}|{zona}"] = t["pertama"]

        if alerts:
            self._simpan()
        return alerts

    def _simpan(self):
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        sementara = self.state_path.with_suffix(".tmp")
        sementara.write_text(json.dumps(self.sudah_dilaporkan, indent=1), encoding="utf-8")
        os.replace(sementara, self.state_path)
