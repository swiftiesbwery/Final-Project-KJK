"""POL-03: deteksi pola DNS smuggling."""

from collections import defaultdict, Counter
from datetime import datetime
from math import log2
from typing import Iterable

from detect.config import Config
from detect.detectors.base import from_zeek_ts, new_alert


class DNSSmugglingDetector:
    name = "dns_smuggling"
    policy_id = "POL-03"

    def __init__(self, cfg: Config):
        self.cfg = cfg
        params = cfg.params(self.policy_id)
        self.window = cfg.seconds(self.policy_id, "window")
        self.min_label_length = int(params["min_label_length"])
        self.min_label_entropy = float(params["min_label_entropy"])
        self.max_queries = int(params["max_queries_per_domain"])
        self.max_txt_ratio = float(params["max_txt_ratio_pct"])

    @staticmethod
    def _entropy(label: str) -> float:
        if not label:
            return 0.0

        counts = Counter(label.lower())
        total = len(label)

        return -sum(
            (count / total) * log2(count / total)
            for count in counts.values()
        )

    @staticmethod
    def _domain(query: str) -> tuple[str, list[str]]:
        labels = query.rstrip(".").lower().split(".")
        if len(labels) < 2 or any(not label for label in labels):
            return "", []

        return ".".join(labels[-2:]), labels[:-2]

    def process(self, records: Iterable[dict], now: datetime) -> list[dict]:
        if now.tzinfo is None:
            raise ValueError("now harus timezone-aware")

        groups = defaultdict(list)

        for record in records:
            if record.get("_log") not in (None, "dns"):
                continue

            try:
                ts = float(record["ts"])
                src_ip = str(record["id.orig_h"])
                dst_ip = str(record["id.resp_h"])
                query = str(record["query"]).strip()
                
                if not query:
                    continue
            except (KeyError, TypeError, ValueError, OverflowError):
                continue

            domain, subdomain_labels = self._domain(query)
            if not domain:
                continue

            suspicious_labels = [
                label for label in subdomain_labels
                if len(label) >= self.min_label_length
                and self._entropy(label) >= self.min_label_entropy
            ]

            bucket = int(ts // self.window)
            key = (src_ip, dst_ip, domain, bucket)

            groups[key].append({
                "ts": ts,
                "query": query,
                "suspicious_labels": suspicious_labels,
                "qtype": str(
                    record.get("qtype_name", record.get("qtype", ""))
                ).upper(),
                "uid": record.get("uid"),
            })

        alerts = []

        for (src_ip, dst_ip, domain, bucket), queries in groups.items():
            total_queries = len(queries)
            if total_queries == 0:
                continue

            suspicious = [
                item for item in queries
                if item["suspicious_labels"]
            ]

            if not suspicious:
                continue

            txt_count = sum(
                item["qtype"] == "TXT" for item in queries
            )
            txt_ratio = txt_count / total_queries * 100

            if (
                total_queries <= self.max_queries
                and txt_ratio <= self.max_txt_ratio
            ):
                continue

            timestamps = [item["ts"] for item in queries]
            event_ts = from_zeek_ts(max(timestamps))

            src_zone = self.cfg.zone_of(src_ip)
            dst_zone = self.cfg.zone_of(dst_ip)

            uids = [
                item["uid"] for item in queries
                if item.get("uid")
            ]

            max_label = max(
                (
                    label
                    for item in suspicious
                    for label in item["suspicious_labels"]
                ),
                key=len,
            )

            length_score = min(
                25,
                max(0, len(max_label) - self.min_label_length) / 2,
            )
            entropy_score = min(
                25,
                self._entropy(max_label) / self.min_label_entropy * 15,
            ) if self.min_label_entropy > 0 else 25
            volume_score = min(
                25,
                total_queries / max(self.max_queries, 1) * 15,
            )
            zone_score = max(
                self.cfg.sensitivity(src_zone),
                self.cfg.sensitivity(dst_zone),
            ) * 10
            risk_score = min(
                100,
                round(length_score + entropy_score + volume_score + zone_score),
            )

            alerts.append(new_alert(
                detector=self,
                ts=event_ts,
                severity="high",
                score=risk_score,
                summary=(
                    f"Pola DNS mencurigakan dari {src_ip} ke domain "
                    f"{domain}: {total_queries} query dalam window "
                    f"5 menit, rasio TXT {txt_ratio:.1f}%."
                ),
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_zone=src_zone,
                dst_zone=dst_zone,
                window_start=from_zeek_ts(bucket * self.window),
                window_end=from_zeek_ts((bucket + 1) * self.window),
                zeek_uids=uids,
                metrics={
                    "domain": domain,
                    "query_count": total_queries,
                    "suspicious_query_count": len(suspicious),
                    "txt_query_count": txt_count,
                    "txt_ratio_pct": round(txt_ratio, 2),
                    "max_label_length": len(max_label),
                    "max_label_entropy": round(
                        self._entropy(max_label), 3
                    ),
                    "window_seconds": self.window,
                },
                attack=self.cfg.policy["policies"][self.policy_id].get(
                    "attack", []
                ),
            ))

        return alerts
