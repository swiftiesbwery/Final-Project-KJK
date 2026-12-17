"""POL-02: deteksi koneksi periodik (beaconing)."""

from collections import defaultdict
from datetime import datetime
from statistics import mean, pstdev
from typing import Iterable

from detect.config import Config, parse_duration
from detect.detectors.base import from_zeek_ts, new_alert


class BeaconingDetector:
    name = "beaconing"
    policy_id = "POL-02"

    def __init__(self, cfg: Config):
        self.cfg = cfg
        params = cfg.params(self.policy_id)
        self.window = cfg.seconds(self.policy_id, "window")
        self.min_connections = int(params["min_connections"])
        self.max_interval_cv = float(params["max_interval_cv"])
        self.min_interval = parse_duration(params["min_interval"])
        self.max_interval = parse_duration(params["max_interval"])

    def process(self, records: Iterable[dict], now: datetime) -> list[dict]:
        if now.tzinfo is None:
            raise ValueError("now harus timezone-aware")

        groups = defaultdict(list)

        for record in records:
            if record.get("_log") not in (None, "conn"):
                continue

            try:
                ts = float(record["ts"])
                src_ip = str(record["id.orig_h"])
                dst_ip = str(record["id.resp_h"])
                dst_port = int(record["id.resp_p"])
                proto = str(record["proto"])

                if not 0 <= dst_port <= 65535:
                    continue
            except (KeyError, TypeError, ValueError, OverflowError):
                continue

            key = (src_ip, dst_ip, dst_port, proto)
            groups[key].append(record)

        alerts = []

        for (src_ip, dst_ip, dst_port, proto), connections in groups.items():
            connections.sort(key=lambda item: float(item["ts"]))
            latest_ts = float(connections[-1]["ts"])

            window_records = [
                item for item in connections
                if latest_ts - self.window < float(item["ts"]) <= latest_ts
            ]

            if len(window_records) < self.min_connections:
                continue

            timestamps = [float(item["ts"]) for item in window_records]
            intervals = [
                later - earlier
                for earlier, later in zip(timestamps, timestamps[1:])
            ]

            if not intervals or any(
                interval < self.min_interval or interval > self.max_interval
                for interval in intervals
            ):
                continue

            average_interval = mean(intervals)
            if average_interval == 0:
                continue

            interval_cv = pstdev(intervals) / average_interval

            if interval_cv > self.max_interval_cv:
                continue

            event_ts = from_zeek_ts(timestamps[-1])
            window_start = from_zeek_ts(timestamps[0])
            window_end = event_ts

            src_zone = self.cfg.zone_of(src_ip)
            dst_zone = self.cfg.zone_of(dst_ip)

            uids = [
                item["uid"] for item in window_records
                if item.get("uid")
            ]

            anomaly_score = min(
                50,
                round(30 + (1 - interval_cv / self.max_interval_cv) * 20)
                if self.max_interval_cv > 0 else 50,
            )
            zone_score = max(
                self.cfg.sensitivity(src_zone),
                self.cfg.sensitivity(dst_zone),
            ) * 10
            risk_score = min(100, anomaly_score + zone_score)

            alerts.append(new_alert(
                detector=self,
                ts=event_ts,
                severity="high",
                score=risk_score,
                summary=(
                    f"Koneksi periodik terdeteksi dari {src_ip} ke "
                    f"{dst_ip}:{dst_port}/{proto}: {len(window_records)} "
                    f"koneksi dengan rata-rata interval "
                    f"{average_interval:.2f} detik "
                    f"(CV {interval_cv:.3f})."
                ),
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_zone=src_zone,
                dst_zone=dst_zone,
                window_start=window_start,
                window_end=window_end,
                zeek_uids=uids,
                metrics={
                    "connections": len(window_records),
                    "interval_mean_seconds": round(average_interval, 3),
                    "interval_stddev_seconds": round(pstdev(intervals), 3),
                    "interval_cv": round(interval_cv, 5),
                    "min_interval_seconds": min(intervals),
                    "max_interval_seconds": max(intervals),
                    "window_seconds": self.window,
                    "dst_port": dst_port,
                    "proto": proto,
                },
                attack=self.cfg.policy["policies"][self.policy_id].get(
                    "attack", []
                ),
            ))

        return alerts
