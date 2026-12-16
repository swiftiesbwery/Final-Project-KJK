"""Unit test modul Triage Note (4 langkah Week 14 + validasi mode --final)."""

from __future__ import annotations

import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from intel.feed import FeedSnapshot  # noqa: E402
from intel.lookup import ZoneDirectory  # noqa: E402
from triage.context import summarize_zeek_records  # noqa: E402
from triage.generator import enrich_and_triage, triage_alert  # noqa: E402
from validate_alerts import check_alert, load_validator  # noqa: E402

VALIDATOR = load_validator()
ZONES = ZoneDirectory(ROOT / "policy" / "zones.yaml")


def _mock_alerts() -> list[dict]:
    lines = (ROOT / "samples" / "alerts-mock.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def test_semua_mock_alert_lolos_validasi_final():
    snap = FeedSnapshot(indicators={"203.0.113.66": "lab-local"}, stale=False, status_note=None)
    now = datetime(2026, 12, 16, 8, 0, 0, tzinfo=timezone.utc)

    for raw in _mock_alerts():
        final = enrich_and_triage(raw, snapshot=snap, zones=ZONES, now=now)
        assert final["triage"] is not None
        assert check_alert(final, VALIDATOR, final=True) == []


def test_pol06_dan_unknown_policy_fallback_tetap_punya_triage():
    snap = FeedSnapshot(indicators={"50.16.16.211": "feodotracker"}, stale=False, status_note=None)
    base = _mock_alerts()[1]

    for pol in ("POL-06", "POL-99"):
        a = copy.deepcopy(base)
        a["policy_id"] = pol
        a["dst_ip"] = "50.16.16.211"
        a["attack"] = []
        final = enrich_and_triage(a, snapshot=snap, zones=ZONES)
        assert final["triage"] is not None
        assert check_alert(final, VALIDATOR, final=True) == []


def test_hitung_session_memakai_ts_zeek_dalam_window():
    alert = _mock_alerts()[1]  # window 03:00:00Z - 03:04:05Z, uid CNfwMock02a/b
    records = [
        {
            "ts": 1797390060.0,  # dalam window? cek langsung dengan uid juga
            "uid": "CNfwMock02a",
            "id.orig_h": "192.168.10.50",
            "id.resp_h": "203.0.113.66",
            "orig_bytes": 120,
            "resp_bytes": 480,
            "conn_state": "SF",
        },
        {
            "ts": 1797390120.0,
            "uid": "CNfwMock02b",
            "id.orig_h": "192.168.10.50",
            "id.resp_h": "203.0.113.66",
            "orig_bytes": 100,
            "resp_bytes": 400,
            "conn_state": "SF",
        },
    ]
    summary = summarize_zeek_records(alert, records)
    assert summary is not None
    assert summary["count"] == 2
    assert summary["bytes_out"] == 220

    triaged = triage_alert(alert, zeek_records=records)
    assert "2 session Zeek cocok" in triaged["triage"]["sessions"]
    assert check_alert(triaged, VALIDATOR, final=True) == []


def test_pol05_host_log_membaca_conn_states_dari_detektor():
    """Detektor zone_matrix (POL-05) menulis metrics.conn_states (list), bukan conn_state."""
    from triage.generator import triage_alert
    alert = {"id": "a-1", "policy_id": "POL-05", "severity": "medium", "score": 45,
             "src_ip": "192.168.10.50", "dst_ip": "172.16.20.10", "src_zone": "office", "dst_zone": "data",
             "summary": "uji", "evidence": {"zeek_uids": [], "window_start": "2026-12-16T20:00:00Z",
             "window_end": "2026-12-16T20:00:00Z", "metrics": {"conn_states": ["REJ", "S0"]}}}
    assert "(REJ,S0)" in triage_alert(alert)["triage"]["host_log"]
    alert["evidence"]["metrics"] = {"conn_state": "SF"}
    assert "(SF)" in triage_alert(alert)["triage"]["host_log"]
