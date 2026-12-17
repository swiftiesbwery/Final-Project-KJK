"""Antarmuka detektor dan pembuat alert.

Setiap detektor memiliki atribut `name` dan `policy_id`, serta method
`process(records, now)` yang menerima record log Zeek (dict) dan mengembalikan
list alert sesuai schema/alert.schema.json.

Detektor tidak membaca Loki atau file secara langsung; engine yang memberikan
record, sehingga detektor dapat diuji langsung dengan data di samples/.

Alert dari detektor selalu memiliki ti/triage/response = None. Field tersebut
diisi kemudian oleh modul threat intel, triage, dan perbaikan firewall.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Iterable, Protocol

SEVERITIES = ("low", "medium", "high", "critical")
ZONES = ("office", "dmz", "data", "internet", "mgmt", "unknown")


class Detector(Protocol):
    name: str        # contoh: "beaconing" (huruf kecil, angka, garis bawah)
    policy_id: str   # contoh: "POL-02"

    def process(self, records: Iterable[dict], now: datetime) -> list[dict]:
        """records: dict log Zeek dengan field baku + key tambahan "_log"
        ("conn", "dns", "ssl", ...). now: waktu sekarang (UTC, timezone-aware).
        Kembalikan list alert buatan new_alert()."""
        ...


def utc_iso(t: datetime) -> str:
    """datetime -> '2026-12-15T15:04:05Z'. Menolak datetime tanpa zona waktu,
    karena itu sumber bug klasik (UTC vs WIB tertukar)."""
    if t.tzinfo is None:
        raise ValueError("datetime harus timezone-aware (pakai timezone.utc)")
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_zeek_ts(ts: float) -> datetime:
    """Field 'ts' Zeek (epoch detik, float) -> datetime UTC."""
    return datetime.fromtimestamp(ts, tz=timezone.utc)


def new_alert(
    *,
    detector: Detector,
    ts: datetime,
    severity: str,
    score: int,
    summary: str,
    src_ip: str | None,
    dst_ip: str | None,
    src_zone: str,
    dst_zone: str,
    window_start: datetime,
    window_end: datetime,
    zeek_uids: list[str] | None = None,
    metrics: dict | None = None,
    attack: list[str] | None = None,
    src_mac: str | None = None,
    pcap_hint: str | None = None,
) -> dict:
    """Buat alert yang pasti berbentuk sesuai skema. Semua detektor sebaiknya memakai
    fungsi ini, bukan menyusun dict sendiri, supaya format seragam."""
    if severity not in SEVERITIES:
        raise ValueError(f"severity harus salah satu {SEVERITIES}")
    if not 0 <= score <= 100:
        raise ValueError("score harus 0-100")
    for z in (src_zone, dst_zone):
        if z not in ZONES:
            raise ValueError(f"zona '{z}' tidak dikenal; pakai salah satu {ZONES}")

    return {
        "id": f"a-{ts.astimezone(timezone.utc):%Y%m%d}-{secrets.token_hex(4)}",
        "ts": utc_iso(ts),
        "policy_id": detector.policy_id,
        "detector": detector.name,
        "severity": severity,
        "score": int(score),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_zone": src_zone,
        "dst_zone": dst_zone,
        "summary": summary,
        "evidence": {
            "zeek_uids": list(zeek_uids or []),
            "window_start": utc_iso(window_start),
            "window_end": utc_iso(window_end),
            "metrics": dict(metrics or {}),
            "src_mac": src_mac,
            "pcap_hint": pcap_hint,
        },
        "attack": list(attack or []),
        "ti": None,
        "triage": None,
        "response": None,
    }
