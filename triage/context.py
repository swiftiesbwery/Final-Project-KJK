"""Pengumpul konteks session Zeek untuk langkah ke-2 triage Week 14."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from detect.detectors.base import from_zeek_ts


def _parse_utc(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).astimezone(timezone.utc)


def _match_alert_record(alert: dict, rec: dict, win_start: datetime, win_end: datetime) -> bool:
    """Cocokkan record Zeek dengan alert via uid atau (IP + ts Zeek dalam window)."""
    uids = set(alert.get("evidence", {}).get("zeek_uids") or [])
    if rec.get("uid") and rec["uid"] in uids:
        return True

    ts_val = rec.get("ts")
    if ts_val is None:
        return False
    rec_ts = from_zeek_ts(float(ts_val))
    if not (win_start <= rec_ts <= win_end):
        return False

    src_ip = alert.get("src_ip")
    dst_ip = alert.get("dst_ip")
    if src_ip is None and dst_ip is None:
        return False
    orig = rec.get("id.orig_h")
    resp = rec.get("id.resp_h")
    return (src_ip is None or orig == src_ip) and (dst_ip is None or resp == dst_ip)


def summarize_zeek_records(alert: dict, records: Iterable[dict]) -> dict | None:
    """Hitung jumlah session, total byte, dan daftar state koneksi dari record Zeek."""
    ev = alert.get("evidence", {})
    if not ev.get("window_start") or not ev.get("window_end"):
        return None
    win_start = _parse_utc(ev["window_start"])
    win_end = _parse_utc(ev["window_end"])

    matched = [r for r in records if _match_alert_record(alert, r, win_start, win_end)]
    if not matched:
        return None

    bytes_out = sum(int(r.get("orig_bytes") or 0) for r in matched)
    bytes_in = sum(int(r.get("resp_bytes") or 0) for r in matched)
    states = sorted({str(r["conn_state"]) for r in matched if r.get("conn_state")})
    return {
        "count": len(matched),
        "bytes_out": bytes_out,
        "bytes_in": bytes_in,
        "states": states,
    }


def fetch_zeek_from_loki(
    alert: dict,
    loki_url: str = "http://localhost:3100",
    timeout: float = 3.0,
) -> list[dict]:
    """Ambil record Zeek conn.log dari Loki (dengan buffer waktu ingest). Return [] bila gagal."""
    ev = alert.get("evidence", {})
    if not ev.get("window_start") or not ev.get("window_end"):
        return []

    win_start = _parse_utc(ev["window_start"]) - timedelta(minutes=1)
    win_end = _parse_utc(ev["window_end"]) + timedelta(minutes=5)
    params = urllib.parse.urlencode(
        {
            "query": '{job="zeek", log="conn"}',
            "start": str(int(win_start.timestamp() * 1_000_000_000)),
            "end": str(int(win_end.timestamp() * 1_000_000_000)),
            "limit": "500",
        }
    )
    url = f"{loki_url.rstrip('/')}/loki/api/v1/query_range?{params}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return []

    records: list[dict] = []
    for stream in payload.get("data", {}).get("result", []):
        for _, line in stream.get("values", []):
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def load_zeek_file(path: Path | str) -> list[dict]:
    """Baca file conn.log JSON lines lokal (untuk uji offline/samples)."""
    p = Path(path)
    if not p.exists():
        return []
    out: list[dict] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out
