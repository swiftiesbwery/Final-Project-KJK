#!/usr/bin/env python3
"""Mode replay Network Flow Watch (Orang 2).

Alur: editcap -t (geser waktu) -> zeek -r (folder terisolasi) -> Loki (source="replay").
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

WIB = ZoneInfo("Asia/Jakarta")
DROP_LOGS = {"telemetry", "loaded_scripts", "packet_filter"}


def read_pcap_bounds(pcap: Path) -> tuple[float, float]:
    """Ambil epoch (paket pertama, paket terakhir) dari file pcap."""
    if shutil.which("capinfos"):
        out = subprocess.check_output(
            ["capinfos", "-a", "-e", "-S", "-M", str(pcap)],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        start = end = None
        for line in out.splitlines():
            if line.startswith("First packet time:"):
                start = float(line.split(":", 1)[1].strip())
            elif line.startswith("Last packet time:"):
                end = float(line.split(":", 1)[1].strip())
        if start is not None and end is not None:
            return start, max(start, end)

    out = subprocess.check_output(
        ["tcpdump", "-tt", "-c", "1", "-nr", str(pcap)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    first_line = next((ln for ln in out.splitlines() if ln.strip()), "")
    if not first_line:
        raise ValueError(f"Pcap kosong atau tidak terbaca: {pcap}")
    ts = float(first_line.split()[0])
    return ts, ts


def compute_shift(
    first_ts: float,
    last_ts: float,
    target_wib: str | None,
    explicit_shift: float | None,
    now_utc: datetime | None = None,
) -> float:
    """Hitung detik pergeseran untuk editcap -t."""
    if explicit_shift is not None:
        return float(explicit_shift)
    if not target_wib:
        return 0.0

    hour_s, min_s = target_wib.split(":")
    now_wib = (now_utc or datetime.now(timezone.utc)).astimezone(WIB)
    duration = max(0.0, last_ts - first_ts)

    # Pilih jam target WIB terakhir agar seluruh rentang pcap berada di masa lalu.
    target = now_wib.replace(hour=int(hour_s), minute=int(min_s), second=0, microsecond=0)
    while target.timestamp() + duration > now_wib.timestamp() - 60:
        target -= timedelta(days=1)

    return target.timestamp() - first_ts


def push_loki(loki_url: str, log_name: str, lines: list[str], batch_size: int = 200) -> int:
    """Kirim baris log JSON Zeek ke Loki pada stream source="replay".

    Timestamp entri Loki memakai waktu kirim saat ini (mengikuti perilaku Alloy)
    supaya langsung terbaca tanpa menunggu flush ingester (30m), sedangkan field
    "ts" di dalam JSON tetap mempertahankan waktu malam hasil editcap.
    """
    parsed: list[tuple[float, str]] = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            ts_val = float(json.loads(raw)["ts"])
        except (ValueError, KeyError, TypeError):
            continue
        parsed.append((ts_val, raw))

    if not parsed:
        return 0

    parsed.sort(key=lambda item: item[0])
    base_ns = time.time_ns()
    endpoint = loki_url.rstrip("/") + "/loki/api/v1/push"
    labels = {"job": "zeek", "log": log_name, "source": "replay"}

    sent = 0
    for i in range(0, len(parsed), batch_size):
        chunk = [
            [str(base_ns + i + idx), line]
            for idx, (_, line) in enumerate(parsed[i : i + batch_size])
        ]
        body = json.dumps({"streams": [{"stream": labels, "values": chunk}]}).encode()
        req = urllib.request.Request(
            endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status not in (200, 204):
                    raise RuntimeError(f"Loki status {resp.status}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Loki menolak {log_name} (HTTP {exc.code}): {detail}") from exc
        sent += len(chunk)
    return sent


def main() -> int:
    p = argparse.ArgumentParser(description="Replay pcap dengan geser waktu -> Zeek -> Loki")
    p.add_argument("pcap", type=Path, help="File pcap input")
    p.add_argument("--target-wib", default="02:00", help="Jam target WIB (HH:MM), default 02:00")
    p.add_argument("--shift", type=float, default=None, help="Geser persis N detik (timpa --target-wib)")
    p.add_argument("--loki-url", default="http://10.50.0.5:3100", help="URL Loki VM-mgmt")
    p.add_argument("--no-push", action="store_true", help="Jangan kirim ke Loki (hanya zeek -r)")
    p.add_argument("--out-dir", type=Path, default=None, help="Salin log Zeek hasil replay ke folder ini")
    p.add_argument("--zeek-bin", default="/opt/zeek/bin/zeek")
    p.add_argument("--zeek-script", default="/opt/nfw/sensor/zeek/nfw.zeek")
    args = p.parse_args()

    if not args.pcap.is_file():
        print(f"File tidak ditemukan: {args.pcap}", file=sys.stderr)
        return 1

    first_ts, last_ts = read_pcap_bounds(args.pcap)
    shift_s = compute_shift(first_ts, last_ts, args.target_wib, args.shift)
    new_first_wib = datetime.fromtimestamp(first_ts + shift_s, tz=WIB)
    print(f"[replay] geser={shift_s:.1f}s -> awal={new_first_wib.isoformat()}")

    with tempfile.TemporaryDirectory(prefix="nfw-replay-") as tmp:
        workdir = Path(tmp)
        shifted_pcap = workdir / "shifted.pcap"
        subprocess.run(
            ["editcap", "-t", f"{shift_s:.6f}", str(args.pcap), str(shifted_pcap)],
            check=True,
        )

        subprocess.run(
            [
                args.zeek_bin,
                "-r",
                str(shifted_pcap),
                "local",
                args.zeek_script,
                "Log::default_rotation_interval=0secs",
                f"Log::default_rotation_dir={workdir / 'archive'}",
            ],
            cwd=workdir,
            check=True,
        )

        if args.out_dir:
            args.out_dir.mkdir(parents=True, exist_ok=True)

        total_sent = 0
        for log_file in sorted(workdir.glob("*.log")):
            if log_file.stem in DROP_LOGS:
                continue
            if args.out_dir:
                shutil.copy2(log_file, args.out_dir / log_file.name)
            if not args.no_push:
                n = push_loki(args.loki_url, log_file.stem, log_file.read_text().splitlines())
                if n:
                    print(f"[replay] pushed {n} baris -> job=zeek log={log_file.stem} source=replay")
                    total_sent += n

    print(f"[replay] selesai (total dikirim ke Loki: {total_sent})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
