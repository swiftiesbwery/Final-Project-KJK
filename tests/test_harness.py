"""Tes logika pencocokan harness (perbaikan fase 4)."""
import importlib.util
from datetime import datetime, timezone
from pathlib import Path

spec = importlib.util.spec_from_file_location("harness", Path(__file__).parent / "harness.py")
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)

T0 = datetime(2026, 12, 16, 19, 58, 31, tzinfo=timezone.utc)


def tes(tid, src, dst, start_s, extra=None, pol="POL-05"):
    t = T0.replace(second=start_s)
    return {"test_id": tid, "pol": pol, "card": "x", "host": "h", "src_ip": src, "dst": dst,
            "extra": extra or {}, "start": t, "end": t, "status": "done"}


def alert(aid, pol, src, dst, s):
    return {"id": aid, "policy_id": pol, "src_ip": src, "dst_ip": dst, "ts": f"2026-12-16T19:58:{s:02d}Z"}


def test_dua_tes_dari_host_sama_tidak_berbagi_alert():
    tests = [tes("a", "192.168.10.50", "172.16.20.10:5432", 31), tes("b", "192.168.10.50", "203.0.113.66:53", 33)]
    alerts = [alert("A", "POL-05", "192.168.10.50", "172.16.20.10", 31),
              alert("B", "POL-05", "192.168.10.50", "203.0.113.66", 33)]
    rows, sisa = harness.match(tests, alerts, T0)
    assert [r["alert_id"] for r in rows] == ["A", "B"] and sisa == []


def test_pol06_dari_kartu_yang_menyentuh_indikator_ti_bukan_fp():
    t = tes("b", "192.168.10.50", "203.0.113.66:80", 31, pol="POL-02")
    alerts = [alert("C", "POL-02", "192.168.10.50", "203.0.113.66", 40),
              alert("T", "POL-06", "192.168.10.50", "203.0.113.66", 31),
              alert("X", "POL-06", "192.168.10.51", "203.0.113.66", 35)]   # host lain: tetap FP
    rows, sisa = harness.match([t], alerts, T0)
    assert rows[0]["ti_alerts"] == ["T"] and [a["id"] for a in sisa] == ["X"]


def test_kartu_dns_domain_ti_mengharapkan_pol06():
    t = tes("d", "192.168.10.51", "172.16.10.53:53", 31, {"domain": "evil.test"}, pol="POL-03")
    assert harness.ti_expected(t)
    assert not harness.ti_expected(tes("e", "192.168.10.50", "172.16.20.10:5432", 31))
