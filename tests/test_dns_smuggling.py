from datetime import datetime, timezone

from detect.config import Config
from detect.detectors.dns_smuggling import DNSSmugglingDetector


LABEL = "a8f3k9m2x7q4w6z1b5n0c8v3p9r2t6y4p7s1k3m9"
BASE_TS = 1797200100


def make_record(ts, query, uid):
    return {
        "_log": "dns",
        "ts": ts,
        "id.orig_h": "192.168.10.50",
        "id.resp_h": "203.0.113.53",
        "query": query,
        "qtype_name": "TXT",
        "uid": uid,
    }


def make_detector():
    return DNSSmugglingDetector(Config())


def test_dns_smuggling_detected():
    detector = make_detector()
    records = [
        make_record(BASE_TS + i, f"{LABEL}.example.com", f"C{i}")
        for i in range(101)
    ]

    alerts = detector.process(records, datetime.now(timezone.utc))

    assert len(alerts) == 1
    assert alerts[0]["policy_id"] == "POL-03"
    assert alerts[0]["detector"] == "dns_smuggling"


def test_short_label_ignored():
    detector = make_detector()
    records = [
        make_record(BASE_TS + i, "normal.example.com", f"C{i}")
        for i in range(110)
    ]

    assert detector.process(records, datetime.now(timezone.utc)) == []


def test_below_query_threshold_ignored():
    detector = make_detector()
    records = [
        make_record(BASE_TS + i, f"{LABEL}.example.com", f"C{i}")
        for i in range(100)
    ]

    for record in records:
        record["qtype_name"] = "A"

    assert detector.process(records, datetime.now(timezone.utc)) == []


def test_event_timestamp_from_zeek_ts():
    detector = make_detector()
    records = [
        make_record(BASE_TS + i, f"{LABEL}.example.com", f"C{i}")
        for i in range(101)
    ]

    alerts = detector.process(records, datetime.now(timezone.utc))

    expected = datetime.fromtimestamp(
        BASE_TS + 100, timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    assert alerts[0]["ts"] == expected
