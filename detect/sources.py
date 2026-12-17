"""Sumber data untuk engine. Hasilnya selalu list dict record Zeek + key "_log"."""

from __future__ import annotations

import gzip
import json
import requests

from datetime import datetime, timedelta, timezone
from pathlib import Path


def log_type(path) -> str:
    """Mengambil jenis log dari nama file."""
    return Path(path).name.split(".")[0]


def _buka(path: Path):
    """Membuka file biasa atau file gzip."""
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


class FileSource:
    def __init__(self, *paths):
        self.paths = paths
        self.rusak = 0

    def _daftar_file(self) -> list[Path]:
        hasil = []

        for p in map(Path, self.paths):
            if p.is_dir():
                hasil += sorted(
                    list(p.glob("*.log")) + list(p.glob("*.log.gz"))
                )
            else:
                hasil.append(p)

        return hasil

    def read(self) -> list[dict]:
        records = []

        for berkas in self._daftar_file():
            jenis = log_type(berkas)

            with _buka(berkas) as f:
                for baris in f:
                    baris = baris.strip()

                    if not baris:
                        continue

                    try:
                        rec = json.loads(baris)
                    except json.JSONDecodeError:
                        self.rusak += 1
                        continue

                    if not isinstance(rec, dict) or "ts" not in rec:
                        self.rusak += 1
                        continue

                    rec["_log"] = jenis
                    records.append(rec)

        records.sort(key=lambda r: float(r["ts"]))
        return records


class LokiSource:
    """Mengambil log Zeek dari Loki menggunakan HTTP API."""

    LIMIT = 5000

    def __init__(
        self,
        url="http://10.50.0.5:3100",
        query='{job="zeek"}',
        lookback="5m",
        timeout=10,
    ):
        self.url = url.rstrip("/")
        self.query = query
        self.lookback = lookback
        self.timeout = timeout
        self.session = requests.Session()

    def _get_lookback_seconds(self) -> float:
        """Mengubah lookback s/m/h/d menjadi detik."""
        if not isinstance(self.lookback, str) or len(self.lookback) < 2:
            raise ValueError(f"Format lookback tidak valid: {self.lookback}")

        unit = self.lookback[-1]
        amount = float(self.lookback[:-1])

        units = {
            "s": 1,
            "m": 60,
            "h": 3600,
            "d": 86400,
        }

        if unit not in units or amount <= 0:
            raise ValueError(f"Format lookback tidak valid: {self.lookback}")

        return amount * units[unit]

    def _query(self) -> list[dict]:
        """Hasil mentah query_range: daftar stream Loki."""
        end = datetime.now(timezone.utc)
        start = end - timedelta(seconds=self._get_lookback_seconds())

        response = self.session.get(
            f"{self.url}/loki/api/v1/query_range",
            params={
                "query": self.query,
                "start": str(int(start.timestamp() * 1_000_000_000)),
                "end": str(int(end.timestamp() * 1_000_000_000)),
                "limit": self.LIMIT,
                "direction": "backward",
            },
            timeout=self.timeout,
        )

        response.raise_for_status()

        result = response.json().get("data", {}).get("result", [])
        baris = sum(len(st.get("values", [])) for st in result)
        if baris >= self.LIMIT:
            # direction=backward: baris tertua yang terpotong. Tanda jendela terlalu panjang / trafik terlalu ramai.
            print(f"[WARN] query Loki mencapai limit {self.LIMIT} baris; log tertua di lookback {self.lookback} terpotong")
        return result

    def read_lines(self) -> list[dict]:
        """Setiap baris JSON apa adanya (dipakai untuk alert POL-07)."""
        records = []

        for stream in self._query():
            for _, line in stream.get("values", []):
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if isinstance(record, dict):
                    records.append(record)

        return records

    def read(self) -> list[dict]:
        records = []

        for stream in self._query():
            log_type_value = stream.get("stream", {}).get("log", "unknown")

            for _, line in stream.get("values", []):
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if not isinstance(record, dict) or "ts" not in record:
                    continue

                record["_log"] = log_type_value
                records.append(record)

        records.sort(key=lambda r: float(r["ts"]))
        return records
