from datetime import datetime, timezone

from detect.config import Config
from detect.detectors.night_upload import NightUploadDetector


def record(ts, src, dst, size, uid="test"):
    return {
        "_log": "conn",
        "ts": ts,
        "id.orig_h": src,
        "id.resp_h": dst,
        "orig_bytes": size,
        "uid": uid,
        "orig_l2_addr": "aa:bb:cc:dd:ee:ff",
    }


def test_upload_abnormal_menghasilkan_alert():
    detector = NightUploadDetector(Config())

    # Dua window berbeda: historis dan window terbaru.
    records = [
        record(1797233200, "172.16.20.10", "203.0.113.66", 1_000_000),
        record(1797233803, "172.16.20.10", "203.0.113.66", 60_000_000),
    ]

    alerts = detector.process(
        records,
        datetime.now(timezone.utc),
    )

    assert len(alerts) == 1
    alert = alerts[0]

    assert alert["policy_id"] == "POL-01"
    assert alert["detector"] == "night_upload"
    assert alert["severity"] in ("medium", "high")
    assert alert["src_ip"] == "172.16.20.10"
    assert alert["evidence"]["metrics"]["bytes_out"] == 60_000_000
    assert alert["attack"] == ["T1048"]


def test_upload_di_bawah_minimum_tidak_alert():
    detector = NightUploadDetector(Config())

    records = [
        record(1797233200, "172.16.20.10", "203.0.113.66", 1_000),
        record(1797233803, "172.16.20.10", "203.0.113.66", 10_000_000),
    ]

    assert detector.process(
        records, datetime.now(timezone.utc)
    ) == []


def test_record_tanpa_orig_bytes_dilewati():
    detector = NightUploadDetector(Config())

    records = [{
        "_log": "conn",
        "ts": 1797233803,
        "id.orig_h": "172.16.20.10",
        "id.resp_h": "203.0.113.66",
    }]

    assert detector.process(
        records, datetime.now(timezone.utc)
    ) == []


def test_waktu_alert_dari_ts_zeek():
    detector = NightUploadDetector(Config())

    records = [
        record(1797233200, "172.16.20.10", "203.0.113.66", 1_000_000),
        record(1797233803, "172.16.20.10", "203.0.113.66", 60_000_000),
    ]

    alerts = detector.process(
        records,
        datetime(2030, 1, 1, tzinfo=timezone.utc),
    )

    assert len(alerts) == 1
    assert alerts[0]["ts"].startswith("2026-12-14T")
    assert alerts[0]["evidence"]["window_start"].endswith("Z")
    assert alerts[0]["evidence"]["window_end"].endswith("Z")
