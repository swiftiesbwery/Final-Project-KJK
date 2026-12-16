"""Pengelola feed Threat Intel: Feodo Tracker (abuse.ch) + feed lokal lab (IP & domain) + cache."""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
DEFAULT_LOCAL_FEED = REPO_ROOT / "intel" / "local_feed.txt"
DEFAULT_LOCAL_DOMAINS = REPO_ROOT / "intel" / "local_domains.txt"
DEFAULT_CACHE_DIR = REPO_ROOT / "intel" / ".cache"


def parse_duration(text: str) -> timedelta:
    """Ubah teks durasi kontrak ('30s', '10m', '6h', '7d') menjadi timedelta."""
    s = text.strip().lower()
    units = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
    if len(s) < 2 or s[-1] not in units:
        raise ValueError(f"Format durasi tidak dikenal: {text!r}")
    return timedelta(**{units[s[-1]]: int(s[:-1])})


def _parse_ip_lines(text: str) -> list[str]:
    """Ambil IP valid dari teks satu-IP-per-baris (abaikan komentar '#' & baris kosong)."""
    ips: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            ips.append(str(ipaddress.ip_address(line)))
        except ValueError:
            continue
    return ips


def load_local_feed(path: Path | str = DEFAULT_LOCAL_FEED) -> dict[str, str]:
    """Baca feed IP lokal lab. Mengembalikan dict {ip: 'lab-local'}."""
    p = Path(path)
    if not p.exists():
        return {}
    return {ip: "lab-local" for ip in _parse_ip_lines(p.read_text(encoding="utf-8"))}


def load_local_domains(path: Path | str = DEFAULT_LOCAL_DOMAINS) -> dict[str, str]:
    """Baca feed domain lokal lab. Mengembalikan dict {domain: 'lab-local-domain'}."""
    p = Path(path)
    if not p.exists():
        return {}
    domains: dict[str, str] = {}
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip().lower().rstrip(".")
        if line:
            domains[line] = "lab-local-domain"
    return domains


def download_feodo_ips(url: str = FEODO_URL, timeout: float = 8.0) -> list[str]:
    """Unduh daftar IP C2 dari Feodo Tracker (melempar error bila jaringan/API gagal)."""
    req = urllib.request.Request(url, headers={"User-Agent": "NFW-ThreatIntel/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", errors="replace")
    return _parse_ip_lines(body)


@dataclass
class FeedSnapshot:
    indicators: dict[str, str]  # {ip: nama_feed}
    stale: bool
    status_note: str | None
    domains: dict[str, str] = field(default_factory=dict)  # {domain: nama_feed}


class FeedStore:
    """Menggabungkan feed lokal lab (IP + domain) dan Feodo Tracker dengan cache JSON."""

    def __init__(
        self,
        local_feed_path: Path | str = DEFAULT_LOCAL_FEED,
        local_domain_path: Path | str = DEFAULT_LOCAL_DOMAINS,
        cache_dir: Path | str = DEFAULT_CACHE_DIR,
        max_age: str = "6h",
        feodo_url: str = FEODO_URL,
        timeout: float = 8.0,
    ) -> None:
        self.local_feed_path = Path(local_feed_path)
        self.local_domain_path = Path(local_domain_path)
        self.cache_file = Path(cache_dir) / "feodotracker.json"
        self.max_age = parse_duration(max_age)
        self.feodo_url = feodo_url
        self.timeout = timeout

    def _read_cache(self) -> tuple[datetime | None, list[str]]:
        if not self.cache_file.exists():
            return None, []
        try:
            data = json.loads(self.cache_file.read_text(encoding="utf-8"))
            ts_raw = data["fetched_at"].replace("Z", "+00:00")
            fetched_at = datetime.fromisoformat(ts_raw)
            ips = [str(ipaddress.ip_address(ip)) for ip in data.get("ips", [])]
            return fetched_at, ips
        except (OSError, json.JSONDecodeError, KeyError, ValueError):
            return None, []

    def _write_cache(self, fetched_at: datetime, ips: list[str]) -> None:
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "feed": "feodotracker",
            "fetched_at": fetched_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ips": ips,
        }
        tmp = self.cache_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.cache_file)

    def load(self, now: datetime | None = None, force_refresh: bool = False) -> FeedSnapshot:
        """Ambil seluruh indikator TI (eksternal ter-cache + feed lokal lab)."""
        now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        fetched_at, cached_ips = self._read_cache()

        stale = False
        note: str | None = None
        ext_ips = cached_ips

        cache_fresh = (
            not force_refresh
            and fetched_at is not None
            and (now_utc - fetched_at) <= self.max_age
        )

        if not cache_fresh:
            try:
                ext_ips = download_feodo_ips(self.feodo_url, timeout=self.timeout)
                self._write_cache(now_utc, ext_ips)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                stale = True
                if fetched_at is not None:
                    note = f"feodotracker gagal ({exc}); memakai cache lama"
                    ext_ips = cached_ips
                else:
                    note = f"feodotracker gagal ({exc}); tanpa cache eksternal"
                    ext_ips = []

        indicators: dict[str, str] = {ip: "feodotracker" for ip in ext_ips}
        indicators.update(load_local_feed(self.local_feed_path))
        domains = load_local_domains(self.local_domain_path)
        return FeedSnapshot(indicators=indicators, stale=stale, status_note=note, domains=domains)
