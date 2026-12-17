"""Unit test modul Threat Intel (kasus normal + 3 kasus gagal TI + kontrak skema)."""

from __future__ import annotations

import json
import sys
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from intel import feed as feed_mod  # noqa: E402
from intel.detector import ThreatIntelDetector  # noqa: E402
from intel.feed import FeedSnapshot, FeedStore  # noqa: E402
from intel.lookup import ZoneDirectory, enrich_alert, lookup_ip  # noqa: E402
from validate_alerts import check_alert, load_validator  # noqa: E402

VALIDATOR = load_validator()
ZONES = ZoneDirectory(ROOT / "policy" / "zones.yaml")


def _write_local_feed(tmp_path: Path) -> Path:
    p = tmp_path / "local_feed.txt"
    p.write_text("# komentar\n203.0.113.66\n", encoding="utf-8")
    return p


def test_ip_lab_cocok_dan_ip_privat_diblok_keluar(tmp_path):
    snap = FeedSnapshot(
        indicators={"203.0.113.66": "lab-local", "50.16.16.211": "feodotracker"},
        stale=False,
        status_note=None,
    )
    assert lookup_ip("203.0.113.66", snap, ZONES) == ("lab-local", "203.0.113.66")
    assert lookup_ip("50.16.16.211", snap, ZONES) == ("feodotracker", "50.16.16.211")
    assert lookup_ip("203.0.113.80", snap, ZONES) is None  # internet sah (ext) bukan TI

    # IP privat/lab/link-local tidak pernah boleh dikirim ke API eksternal
    for private_ip in ("192.168.10.50", "172.16.20.10", "10.50.0.4", "203.0.113.66", "fe80::1"):
        assert ZONES.is_external_lookup_allowed(private_ip) is False
    assert ZONES.is_external_lookup_allowed("50.16.16.211") is True


def test_api_gagal_pakai_cache_lama_tanpa_crash(tmp_path, monkeypatch):
    local_p = _write_local_feed(tmp_path)
    cache_dir = tmp_path / "cache"
    t0 = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)

    # Sukses awal -> mengisi cache
    monkeypatch.setattr(feed_mod, "download_feodo_ips", lambda url, timeout=8.0: ["50.16.16.211"])
    store = FeedStore(local_feed_path=local_p, cache_dir=cache_dir, max_age="6h")
    snap1 = store.load(now=t0)
    assert snap1.stale is False
    assert snap1.indicators["50.16.16.211"] == "feodotracker"

    # Cache masih fresh (1 jam kemudian) -> tidak memanggil download sama sekali
    def _should_not_call(*args, **kwargs):
        raise AssertionError("Tidak boleh hit internet saat cache masih fresh")

    monkeypatch.setattr(feed_mod, "download_feodo_ips", _should_not_call)
    snap2 = store.load(now=t0 + timedelta(hours=1))
    assert snap2.stale is False

    # Lewat max_age (7 jam kemudian) dan API rate-limit/gagal -> fallback ke cache lama
    def _fail_429(*args, **kwargs):
        raise urllib.error.URLError("HTTP 429 rate limit")

    monkeypatch.setattr(feed_mod, "download_feodo_ips", _fail_429)
    snap3 = store.load(now=t0 + timedelta(hours=7))
    assert snap3.stale is True
    assert snap3.status_note is not None
    assert snap3.indicators["50.16.16.211"] == "feodotracker"
    assert snap3.indicators["203.0.113.66"] == "lab-local"


def test_api_gagal_tanpa_cache_tetap_jalan(tmp_path, monkeypatch):
    local_p = _write_local_feed(tmp_path)
    monkeypatch.setattr(
        feed_mod,
        "download_feodo_ips",
        lambda *a, **kw: (_ for _ in ()).throw(TimeoutError("timeout")),
    )
    store = FeedStore(local_feed_path=local_p, cache_dir=tmp_path / "empty_cache")
    snap = store.load(now=datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc))
    assert snap.stale is True
    assert snap.indicators == {"203.0.113.66": "lab-local"}


def test_pol06_detector_pakai_zeek_ts_dan_lolos_skema():
    snap = FeedSnapshot(
        indicators={"203.0.113.66": "lab-local"},
        stale=False,
        status_note=None,
    )
    det = ThreatIntelDetector(snapshot=snap, zones=ZONES)
    records = [
        {
            "_log": "conn",
            "ts": 1797250000.0,
            "uid": "CtestTi01",
            "id.orig_h": "172.16.20.10",
            "id.resp_h": "203.0.113.66",
            "id.resp_p": 443,
            "orig_l2_addr": "02:00:00:da:00:10",
        },
        {
            "_log": "conn",
            "ts": 1797250010.0,
            "uid": "CtestTi02",
            "id.orig_h": "172.16.20.10",
            "id.resp_h": "203.0.113.66",
            "id.resp_p": 443,
            "orig_l2_addr": "02:00:00:da:00:10",
        },
    ]
    now = datetime(2026, 12, 16, 0, 0, 0, tzinfo=timezone.utc)
    alerts = det.process(records, now)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["policy_id"] == "POL-06"
    assert alert["ts"] != "2026-12-16T00:00:00Z"  # harus dari ts Zeek, bukan now
    assert alert["evidence"]["zeek_uids"] == ["CtestTi01", "CtestTi02"]

    enriched = enrich_alert(alert, snapshot=snap, zones=ZONES, now=now)
    assert enriched["ti"]["match"] is True
    assert enriched["ti"]["feed"] == "lab-local"
    assert check_alert(enriched, VALIDATOR, final=False) == []


def test_domain_ti_cocok_evil_test_dan_abaikan_domain_sah(tmp_path):
    dom_file = tmp_path / "local_domains.txt"
    dom_file.write_text("# domain jahat\nevil.test\n", encoding="utf-8")
    local_ip = _write_local_feed(tmp_path)

    snap = FeedStore(
        local_feed_path=local_ip,
        local_domain_path=dom_file,
        cache_dir=tmp_path / "empty",
    ).load(now=datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc))

    assert snap.domains == {"evil.test": "lab-local-domain"}

    det = ThreatIntelDetector(snapshot=snap, zones=ZONES)
    records = [
        {"_log": "dns", "ts": 1797336682.0, "uid": "Cdns1", "id.orig_h": "192.168.10.51", "id.resp_h": "172.16.10.53", "id.resp_p": 53, "query": "abc123.evil.test"},
        {"_log": "dns", "ts": 1797336683.0, "uid": "Cdns2", "id.orig_h": "192.168.10.52", "id.resp_h": "172.16.10.53", "id.resp_p": 53, "query": "web.corp.test"},
        {"_log": "dns", "ts": 1797336684.0, "uid": "Cdns3", "id.orig_h": "192.168.10.52", "id.resp_h": "172.16.10.53", "id.resp_p": 53, "query": "notevil.test"},
        {"_log": "ssl", "ts": 1797336685.0, "uid": "Cssl1", "id.orig_h": "192.168.10.50", "id.resp_h": "203.0.113.80", "id.resp_p": 443, "server_name": "backup.test"},
        {"_log": "ssl", "ts": 1797336686.0, "uid": "Cssl2", "id.orig_h": "192.168.10.50", "id.resp_h": "203.0.113.99", "id.resp_p": 443, "server_name": "c2.evil.test"},
    ]
    alerts = det.process(records, datetime(2026, 12, 15, 11, 0, 0, tzinfo=timezone.utc))
    assert len(alerts) == 2
    for a in alerts:
        enriched = enrich_alert(a, snapshot=snap, zones=ZONES)
        assert enriched["ti"]["match"] is True
        assert enriched["ti"]["feed"] == "lab-local-domain"
        assert enriched["ti"]["indicator"] == "evil.test"
        assert check_alert(enriched, VALIDATOR, final=False) == []
