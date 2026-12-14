"""Detektor POL-06: koneksi yang menyentuh indikator Threat Intel."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Iterable

from detect.detectors.base import from_zeek_ts, new_alert
from intel.feed import FeedSnapshot, FeedStore
from intel.lookup import ZoneDirectory, lookup_ip


class ThreatIntelDetector:
    name = "threat_intel"
    policy_id = "POL-06"

    def __init__(
        self,
        snapshot: FeedSnapshot | None = None,
        zones: ZoneDirectory | None = None,
    ) -> None:
        self._snapshot = snapshot
        self._zones = zones

    def process(self, records: Iterable[dict], now: datetime) -> list[dict]:
        snap = self._snapshot if self._snapshot is not None else FeedStore().load(now=now)
        zdir = self._zones if self._zones is not None else ZoneDirectory()

        # Kelompokkan per (src_ip, dst_ip, feed, indicator) agar tidak membanjiri alert.
        grouped: dict[tuple[str, str, str, str], list[dict]] = defaultdict(list)
        for rec in records:
            if rec.get("_log", "conn") != "conn":
                continue
            src_ip = rec.get("id.orig_h")
            dst_ip = rec.get("id.resp_h")
            if not src_ip or not dst_ip or "ts" not in rec:
                continue

            hit = lookup_ip(dst_ip, snap, zdir) or lookup_ip(src_ip, snap, zdir)
            if hit is None:
                continue
            feed, indicator = hit
            grouped[(src_ip, dst_ip, feed, indicator)].append(rec)

        alerts: list[dict] = []
        for (src_ip, dst_ip, feed, indicator), recs in grouped.items():
            times = [from_zeek_ts(float(r["ts"])) for r in recs]
            win_start, win_end = min(times), max(times)
            src_zone = zdir.ip_to_zone(src_ip)
            dst_zone = zdir.ip_to_zone(dst_ip)
            uids = [r["uid"] for r in recs if r.get("uid")]
            ports = sorted({int(r["id.resp_p"]) for r in recs if r.get("id.resp_p") is not None})
            macs = [r["orig_l2_addr"] for r in recs if r.get("orig_l2_addr")]

            score = 90 if "data" in (src_zone, dst_zone) else 85
            summary = (
                f"{src_ip} ({src_zone}) berkomunikasi dengan indikator TI {indicator} "
                f"({feed}) sebanyak {len(recs)} koneksi"
            )

            alerts.append(
                new_alert(
                    detector=self,
                    ts=win_end,
                    severity="high",
                    score=score,
                    summary=summary,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_zone=src_zone,
                    dst_zone=dst_zone,
                    window_start=win_start,
                    window_end=win_end,
                    zeek_uids=uids,
                    metrics={
                        "connections": len(recs),
                        "dst_ports": ports,
                        "feed": feed,
                        "indicator": indicator,
                    },
                    attack=["T1071"],
                    src_mac=macs[0] if macs else None,
                )
            )
        return alerts
