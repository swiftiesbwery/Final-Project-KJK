"""Kirim alert JSONL hasil modul intel+triage ke Loki untuk uji dashboard (label source=mock)."""

from __future__ import annotations

import argparse
import json
import time
import urllib.request
from pathlib import Path


def push_alerts(jsonl_path: Path, loki_url: str, source: str) -> int:
    lines = [l for l in jsonl_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    base_ns = int(time.time() * 1_000_000_000)
    values = [[str(base_ns + idx * 1_000_000), line] for idx, line in enumerate(lines)]

    payload = {
        "streams": [
            {
                "stream": {"job": "nfw-alert", "source": source},
                "values": values,
            }
        ]
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{loki_url.rstrip('/')}/loki/api/v1/push",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        if resp.status not in (200, 204):
            raise RuntimeError(f"Loki mengembalikan HTTP {resp.status}")
    return len(values)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("jsonl", type=Path, help="File alert final (mis. /tmp/alerts-out.jsonl)")
    ap.add_argument("--loki-url", default="http://localhost:3100")
    ap.add_argument("--source", default="mock", help="Label source di Loki (default: mock)")
    args = ap.parse_args()

    n = push_alerts(args.jsonl, args.loki_url, args.source)
    print(f"Berhasil mengirim {n} alert ke {args.loki_url} (job=nfw-alert, source={args.source})")


if __name__ == "__main__":
    main()
