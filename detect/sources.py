"""Sumber data untuk engine. Hasilnya selalu list dict record Zeek + key "_log".

FileSource: baca log Zeek (JSON, satu record per baris) dari file atau folder.
Dipakai untuk tes, replay, dan data sampel. LokiSource menyusul di tahap berikutnya
dan menghasilkan bentuk dict yang sama, jadi detektor tidak perlu tahu asal datanya.

Waktu kejadian SELALU dari field "ts" di dalam JSON Zeek, bukan dari waktu file/Loki.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path


def log_type(path) -> str:
    """'conn.log' -> 'conn'. Nama hasil rotasi seperti 'conn.2026-12-14.sisa-1.log.gz' -> 'conn'."""
    return Path(path).name.split(".")[0]


def _buka(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


class FileSource:
    def __init__(self, *paths):
        self.paths = paths
        self.rusak = 0   # jumlah baris yang dilewati karena bukan JSON / tanpa ts

    def _daftar_file(self) -> list[Path]:
        hasil = []
        for p in map(Path, self.paths):
            if p.is_dir():
                hasil += sorted(list(p.glob("*.log")) + list(p.glob("*.log.gz")))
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
        # urut menurut waktu kejadian: hasil sama walau file dibaca dalam urutan berbeda
        records.sort(key=lambda r: r["ts"])
        return records
