"""Inisialisasi Engine dan detector."""

from datetime import datetime, timezone

from detect.config import ROOT, Config
from detect.engine import Engine
from detect.flood import FloodFilter
from detect.sources import LokiSource

from detect.detectors.night_upload import NightUploadDetector
from detect.detectors.beaconing import BeaconingDetector
from detect.detectors.dns_smuggling import DNSSmugglingDetector
from detect.detectors.new_device import NewDeviceDetector
from detect.detectors.zone_matrix import ZoneMatrixDetector
from intel.detector import ThreatIntelDetector

# State detektor yang harus bertahan antar-run (tidak masuk git)
STATE_DIR = ROOT / "detect" / "state"


def build_engine():
    cfg = Config()

    detectors = [
        NightUploadDetector(cfg, state_path=STATE_DIR / "pol01-riwayat.json"),
        BeaconingDetector(cfg),
        DNSSmugglingDetector(cfg),
        NewDeviceDetector(cfg, state_path=STATE_DIR / "pol04-perangkat-dilaporkan.json"),
        ZoneMatrixDetector(cfg),
        ThreatIntelDetector(),
    ]

    flood_filter = FloodFilter.from_config(cfg, state_path=STATE_DIR / "cooldown.json")

    return Engine(
        detectors=detectors,
        flood_filter=flood_filter,
        config=cfg,
    )


def run_detection():
    engine = build_engine()
    source = LokiSource()

    now = datetime.now(timezone.utc)
    alerts = engine.run(source, now)

    return alerts
