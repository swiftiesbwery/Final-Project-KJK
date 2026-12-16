from datetime import datetime, timezone

from detect.config import Config
from detect.detectors.beaconing import BeaconingDetector


def conn(ts, uid="u"):
    return {
        "_log": "conn",
        "ts": ts,
        "uid": f"{uid}-{ts}",
        "id.orig_h": "192.168.10.50",
        "id.resp_h": "203.0.113.66",
        "id.resp_p": 443,
        "proto": "tcp",
    }


def test_beaconing_periodik_menghasilkan_alert():
    detector = BeaconingDetector(Config())
    records = [conn(1797233800 + i * 30) for i in range(10)]

    alerts = detector.process(records, datetime.now(timezone.utc))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["policy_id"] == "POL-02"
    assert alert["detector"] == "beaconing"
    assert alert["severity"] == "high"
    assert alert["src_ip"] == "192.168.10.50"
    assert alert["dst_ip"] == "203.0.113.66"
    assert alert["evidence"]["metrics"]["connections"] == 10
    assert alert["evidence"]["metrics"]["interval_cv"] == 0
    assert alert["attack"] == ["T1071"]


def test_koneksi_kurang_dari_minimum_tidak_alert():
    detector = BeaconingDetector(Config())
    records = [conn(1797233800 + i * 30) for i in range(9)]

    assert detector.process(records, datetime.now(timezone.utc)) == []


def test_interval_tidak_konsisten_tidak_alert():
    detector = BeaconingDetector(Config())
    intervals = [10, 10, 10, 10, 10, 10, 10, 10, 100]
    timestamps = [1797233800]

    for interval in intervals:
        timestamps.append(timestamps[-1] + interval)

    records = [conn(ts) for ts in timestamps]

    assert detector.process(records, datetime.now(timezone.utc)) == []


def test_interval_di_luar_batas_tidak_alert():
    detector = BeaconingDetector(Config())
    records = [conn(1797233800 + i * 2) for i in range(10)]

    assert detector.process(records, datetime.now(timezone.utc)) == []


def test_timestamp_alert_berasal_dari_ts_zeek():
    detector = BeaconingDetector(Config())
    records = [conn(1797233800 + i * 30) for i in range(10)]

    alerts = detector.process(
        records, datetime(2030, 1, 1, tzinfo=timezone.utc)
    )

    assert len(alerts) == 1
    assert alerts[0]["ts"].startswith("2026-12-14T")
    assert alerts[0]["evidence"]["window_start"].endswith("Z")
    assert alerts[0]["evidence"]["window_end"].endswith("Z")
