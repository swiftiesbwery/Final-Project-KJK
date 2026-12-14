from datetime import datetime, timezone

import pytest

from detect.engine import Engine


class DummyDetector:
    name = "dummy"
    policy_id = "POL-TEST"

    def __init__(self):
        self.records = []

    def process(self, records, now):
        self.records = list(records)
        return [{"id": "alert-1", "score": 50}]


class DummySource:
    def read(self):
        return [
            {"ts": 200.0, "_log": "conn"},
            {"ts": 100.0, "_log": "dns"},
        ]


class DummyFloodFilter:
    def __init__(self):
        self.called = False

    def filter(self, alerts):
        self.called = True
        return alerts


def test_engine_sorts_records_by_zeek_ts():
    detector = DummyDetector()
    engine = Engine([detector])

    now = datetime(2026, 12, 14, tzinfo=timezone.utc)
    engine.process(
        [{"ts": 200.0}, {"ts": 100.0}],
        now,
    )

    assert [r["ts"] for r in detector.records] == [100.0, 200.0]


def test_engine_combines_detector_alerts():
    detector = DummyDetector()
    engine = Engine([detector])

    now = datetime(2026, 12, 14, tzinfo=timezone.utc)
    alerts = engine.process([{"ts": 100.0}], now)

    assert len(alerts) == 1
    assert alerts[0]["id"] == "alert-1"


def test_engine_uses_flood_filter():
    detector = DummyDetector()
    flood = DummyFloodFilter()
    engine = Engine([detector], flood)

    now = datetime(2026, 12, 14, tzinfo=timezone.utc)
    engine.process([{"ts": 100.0}], now)

    assert flood.called is True


def test_engine_run_reads_source():
    detector = DummyDetector()
    engine = Engine([detector])

    now = datetime(2026, 12, 14, tzinfo=timezone.utc)
    alerts = engine.run(DummySource(), now)

    assert len(alerts) == 1
    assert [r["ts"] for r in detector.records] == [100.0, 200.0]


def test_engine_rejects_naive_datetime():
    engine = Engine([DummyDetector()])

    with pytest.raises(ValueError):
        engine.process(
            [{"ts": 100.0}],
            datetime(2026, 12, 14),
        )


def test_engine_rejects_record_without_ts():
    engine = Engine([DummyDetector()])
    now = datetime(2026, 12, 14, tzinfo=timezone.utc)

    with pytest.raises(ValueError):
        engine.process([{"uid": "abc"}], now)
