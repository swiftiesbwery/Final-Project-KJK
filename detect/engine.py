"""Penghubung sumber log, detektor, dan filter alert."""

from datetime import datetime
from typing import Iterable

from detect.detectors.base import Detector
from detect.flood import FloodFilter


class Engine:
    def __init__(
        self,
        detectors: Iterable[Detector],
        flood_filter: FloodFilter | None = None,
        config=None,
    ):
        self.detectors = list(detectors)
        self.flood_filter = flood_filter
        self.config = config

    def process(self, records: Iterable[dict], now: datetime) -> list[dict]:
        if now.tzinfo is None:
            raise ValueError("now harus timezone-aware (UTC)")

        records = list(records)

        for record in records:
            if "ts" not in record:
                raise ValueError("record Zeek harus memiliki field ts")

        # Urut berdasarkan waktu kejadian Zeek, bukan waktu ingest.
        records.sort(key=lambda r: float(r["ts"]))

        alerts = []
        for detector in self.detectors:
            hasil = detector.process(records, now)
            alerts.extend(hasil)

        if self.config:
            alerts = [a for a in alerts if not self.config.is_allowlisted(a, now)]

        if self.flood_filter:
            alerts = self.flood_filter.filter(alerts)

        return alerts

    def run(self, source, now: datetime) -> list[dict]:
        """Membaca record dari source lalu menjalankan pipeline."""
        return self.process(source.read(), now)
