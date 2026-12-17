"""Pencocokan IP & domain terhadap Threat Intel dengan filter anti-bocor IP privat/lab."""

from __future__ import annotations

import copy
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

import yaml

from detect.detectors.base import utc_iso
from intel.feed import FeedSnapshot, FeedStore

DEFAULT_ZONES_PATH = Path(__file__).resolve().parent.parent / "policy" / "zones.yaml"
EXTRA_INTERNAL_CIDRS = ("10.255.0.0/30", "10.50.0.0/16")


class ZoneDirectory:
    """Membaca peta zona & subnet dari policy/zones.yaml."""

    def __init__(self, zones_path: Path | str = DEFAULT_ZONES_PATH) -> None:
        raw = yaml.safe_load(Path(zones_path).read_text(encoding="utf-8"))
        self.zone_nets: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
        for zone_name, cidrs in raw.get("zones", {}).items():
            for cidr in cidrs:
                self.zone_nets.append((zone_name, ipaddress.ip_network(cidr, strict=False)))

        self.internal_nets = [net for _, net in self.zone_nets] + [
            ipaddress.ip_network(c, strict=False) for c in EXTRA_INTERNAL_CIDRS
        ]
        self.default_public_zone: str = raw.get("default_public_zone", "internet")
        self.default_private_zone: str = raw.get("default_private_zone", "unknown")

    def ip_to_zone(self, ip_str: str | None) -> str:
        """Petakan IP ke nama zona kanonik (office, dmz, data, internet, unknown)."""
        if not ip_str:
            return "unknown"
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return "unknown"

        for zone_name, net in self.zone_nets:
            if addr in net:
                return zone_name
        if addr.is_private or addr.is_link_local or addr.is_loopback or addr.is_multicast:
            return self.default_private_zone
        return self.default_public_zone

    def is_external_lookup_allowed(self, ip_str: str | None) -> bool:
        """True hanya untuk IP publik global yang bukan bagian dari jaringan lab/privat."""
        if not ip_str:
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False

        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
            or not addr.is_global
        ):
            return False

        return not any(addr in net for net in self.internal_nets)


def lookup_ip(
    ip_str: str | None,
    snapshot: FeedSnapshot,
    zones: ZoneDirectory,
) -> tuple[str, str] | None:
    """Cari IP pada feed TI. Mengembalikan (nama_feed, indikator) atau None."""
    if not ip_str:
        return None
    try:
        norm_ip = str(ipaddress.ip_address(ip_str))
    except ValueError:
        return None

    feed = snapshot.indicators.get(norm_ip)
    if not feed:
        return None

    # IP lab hanya boleh cocok dari feed lokal lab; IP publik boleh dari semua feed.
    if feed == "lab-local":
        return feed, norm_ip
    if zones.is_external_lookup_allowed(norm_ip):
        return feed, norm_ip
    return None


def lookup_domain(domain: str | None, snapshot: FeedSnapshot) -> tuple[str, str] | None:
    """Cocokkan domain/subdomain (mis. a1b2.evil.test -> evil.test). Return (feed, indicator) atau None."""
    if not domain:
        return None
    norm = domain.strip().lower().rstrip(".")
    if not norm:
        return None

    for bad_domain, feed in snapshot.domains.items():
        if norm == bad_domain or norm.endswith("." + bad_domain):
            return feed, bad_domain
    return None


def enrich_alert(
    alert: dict,
    snapshot: FeedSnapshot | None = None,
    zones: ZoneDirectory | None = None,
    now: datetime | None = None,
) -> dict:
    """Isi field 'ti' pada alert sesuai schema/alert.schema.json (IP maupun domain)."""
    out = copy.deepcopy(alert)
    src_ip = out.get("src_ip")
    dst_ip = out.get("dst_ip")
    metrics = out.get("evidence", {}).get("metrics") or {}
    domain_candidate = metrics.get("domain") or metrics.get("query") or metrics.get("server_name")

    if src_ip is None and dst_ip is None and not domain_candidate:
        out["ti"] = None
        return out

    snap = snapshot if snapshot is not None else FeedStore().load(now=now)
    zdir = zones if zones is not None else ZoneDirectory()
    checked = utc_iso((now or datetime.now(timezone.utc)).astimezone(timezone.utc))

    # Prioritaskan dst_ip, lalu src_ip, lalu domain di evidence.metrics (untuk DNS smuggling).
    hit = (
        lookup_ip(dst_ip, snap, zdir)
        or lookup_ip(src_ip, snap, zdir)
        or lookup_domain(domain_candidate, snap)
    )

    out["ti"] = {
        "match": hit is not None,
        "feed": hit[0] if hit else None,
        "indicator": hit[1] if hit else None,
        "checked_at": checked,
        "note": snap.status_note,
    }
    return out
