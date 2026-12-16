from datetime import datetime, timezone

from detect.app import build_engine


def test_build_engine_registers_all_detectors():
    engine = build_engine()

    names = [detector.name for detector in engine.detectors]

    assert names == [
        "night_upload",
        "beaconing",
        "dns_smuggling",
        "new_device",
        "zone_matrix",
        "threat_intel",
    ]


def test_engine_processes_empty_records():
    engine = build_engine()

    alerts = engine.process([], datetime.now(timezone.utc))

    assert alerts == []
