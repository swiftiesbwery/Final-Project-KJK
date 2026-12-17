"""Membaca policy.yaml dan zones.yaml, plus helper kecil yang dipakai semua detektor.

Aturan di proyek ini: ambang TIDAK ditulis di kode, selalu dibaca dari policy.yaml.
Semua waktu di dalam program adalah UTC. Konversi ke WIB hanya terjadi di file ini
(method local_time), supaya bug "UTC vs WIB tertukar" hanya mungkin muncul di satu tempat.
"""

from __future__ import annotations

import ipaddress
from datetime import date, datetime, time, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import yaml

ROOT = Path(__file__).resolve().parent.parent
SATUAN_DETIK = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(teks: str) -> int:
    """'10m' -> 600 (detik). Format: angka + satuan s/m/h/d, sesuai konvensi policy.yaml."""
    teks = str(teks).strip()
    if len(teks) < 2 or teks[-1] not in SATUAN_DETIK or not teks[:-1].isdigit():
        raise ValueError(f"durasi tidak valid: {teks!r} (contoh yang benar: '30s', '10m', '7d')")
    return int(teks[:-1]) * SATUAN_DETIK[teks[-1]]


def parse_clock(teks: str) -> time:
    """'22:00' -> time(22, 0)."""
    return datetime.strptime(teks, "%H:%M").time()


def _baca_yaml(path: Path) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


class Config:
    def __init__(self, policy_path: Path | None = None, zones_path: Path | None = None):
        self.policy = _baca_yaml(policy_path or ROOT / "policy" / "policy.yaml")
        self.zones = _baca_yaml(zones_path or ROOT / "policy" / "zones.yaml")
        self.tz = ZoneInfo(self.policy["timezone"])
        # daftar (nama_zona, jaringan) dibuat sekali di awal, dipakai tiap zone_of()
        self._jaringan = [
            (zona, ipaddress.ip_network(cidr))
            for zona, daftar_cidr in self.zones["zones"].items()
            for cidr in daftar_cidr
        ]

    def is_allowlisted(self, alert: dict, now: datetime) -> bool:
        """Cek apakah alert termasuk pengecualian yang masih berlaku."""
        if now.tzinfo is None:
            raise ValueError("now harus timezone-aware")

        today = now.astimezone(timezone.utc).date()

        for item in self.policy.get("allowlist", []):
            if not item.get("reason", "").strip():
                raise ValueError("Setiap entri allowlist wajib memiliki reason")

            if (
                item.get("policy") != alert.get("policy_id")
                or item.get("src") != alert.get("src_ip")
                or item.get("dst") != alert.get("dst_ip")
            ):
                continue

            until = item.get("until")
            if until is not None and today > date.fromisoformat(str(until)):
                continue

            return True

        return False

    # ---- ambang dari policy.yaml ----
    def params(self, policy_id: str) -> dict:
        return self.policy["policies"][policy_id].get("params", {})

    def seconds(self, policy_id: str, nama_param: str) -> int:
        """Ambil parameter berbentuk durasi (contoh: 'window') langsung dalam detik."""
        return parse_duration(self.params(policy_id)[nama_param])

    def longest_window(self, minimum: int = 300) -> int:
        """Jendela deteksi terpanjang di policy (detik), minimal `minimum`.

        Runner harus membaca log sepanjang ini, kalau tidak pola yang butuh jendela panjang
        (mis. beacon lambat POL-02, 15 menit) tidak pernah terlihat utuh (temuan fase 4, T3)."""
        terpanjang = minimum
        for pid, isi in self.policy["policies"].items():
            if "window" in (isi.get("params") or {}):
                terpanjang = max(terpanjang, self.seconds(pid, "window"))
        return terpanjang

    # ---- zona ----
    def zone_of(self, ip: str) -> str:
        alamat = ipaddress.ip_address(ip)
        for zona, jaringan in self._jaringan:
            if alamat in jaringan:
                return zona
        # tidak ada di daftar: publik -> default_public_zone, privat -> default_private_zone
        if alamat.is_global:
            return self.zones["default_public_zone"]
        return self.zones["default_private_zone"]

    def sensitivity(self, zona: str) -> int:
        tabel = self.zones["sensitivity"]
        return tabel.get(zona, tabel["unknown"])

    # ---- waktu ----
    def local_time(self, t: datetime) -> datetime:
        """UTC -> WIB. Satu-satunya tempat konversi zona waktu."""
        if t.tzinfo is None:
            raise ValueError("datetime harus timezone-aware (pakai timezone.utc)")
        return t.astimezone(self.tz)

    def in_window(self, t: datetime, mulai: time, selesai: time) -> bool:
        """Apakah jam lokal t ada di [mulai, selesai). Boleh melewati tengah malam (mulai > selesai)."""
        sekarang = self.local_time(t).time()
        if mulai <= selesai:
            return mulai <= sekarang < selesai
        return sekarang >= mulai or sekarang < selesai

    def is_night(self, t: datetime) -> bool:
        jendela = self.policy["policies"]["POL-01"]["night_window"]
        return self.in_window(t, parse_clock(jendela["start"]), parse_clock(jendela["end"]))
