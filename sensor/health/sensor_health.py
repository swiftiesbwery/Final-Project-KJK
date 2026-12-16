#!/usr/bin/env python3
"""Pemantau kesehatan sensor & pipeline Network Flow Watch (POL-07, Orang 2).

Membaca ambang dari policy/policy.yaml (tanpa hardcode) dan menghasilkan alert
sesuai schema/alert.schema.json (ti/triage/response = None).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

SENSOR_SERVICES = (
    "zeek-sensor",
    "suricata-sensor",
    "pcap-ring",
    "netflow-collector",
    "netflow-exporter",
)
PIPELINE_SERVICES = ("alloy",)
DEFAULT_POL07 = {
    "max_log_gap": "5m",
    "max_capture_loss_pct": 1.0,
    "max_disk_used_pct": 80.0,
    "severity": "critical",
}


def utc_iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_duration_s(text: str) -> int:
    """Konversi durasi policy.yaml ('30s', '5m', '1h', '7d') ke detik."""
    m = re.fullmatch(r"\s*(\d+)\s*([smhd])\s*", str(text))
    if not m:
        raise ValueError(f"Format durasi tidak valid: {text!r}")
    val, unit = int(m.group(1)), m.group(2)
    return val * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def load_pol07_config(policy_path: Path | None) -> dict:
    """Baca parameter POL-07 dari policy.yaml (pakai parser tipis tanpa wajib PyYAML)."""
    cfg = dict(DEFAULT_POL07)
    if not policy_path or not policy_path.is_file():
        return cfg

    in_pol07 = False
    for raw in policy_path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if re.match(r"^\s{2}POL-07:\s*$", line):
            in_pol07 = True
            continue
        if in_pol07 and re.match(r"^\s{0,2}\S", line):
            break
        if not in_pol07:
            continue
        m_gap = re.search(r'max_log_gap:\s*"?([^"\s]+)"?', line)
        if m_gap:
            cfg["max_log_gap"] = m_gap.group(1)
        m_loss = re.search(r"max_capture_loss_pct:\s*([0-9.]+)", line)
        if m_loss:
            cfg["max_capture_loss_pct"] = float(m_loss.group(1))
        m_disk = re.search(r"max_disk_used_pct:\s*([0-9.]+)", line)
        if m_disk:
            cfg["max_disk_used_pct"] = float(m_disk.group(1))
        m_sev = re.search(r"default:\s*([a-z]+)", line)
        if m_sev:
            cfg["severity"] = m_sev.group(1)
    return cfg


def make_pol07_alert(
    *,
    now: datetime,
    window_s: int,
    severity: str,
    summary: str,
    metrics: dict,
    score: int = 95,
) -> dict:
    """Bangun alert POL-07 yang sesuai schema/alert.schema.json."""
    return {
        "id": f"a-{now.astimezone(timezone.utc):%Y%m%d}-{secrets.token_hex(4)}",
        "ts": utc_iso(now),
        "policy_id": "POL-07",
        "detector": "sensor_health",
        "severity": severity,
        "score": score,
        "src_ip": None,
        "dst_ip": None,
        "src_zone": "unknown",
        "dst_zone": "unknown",
        "summary": summary[:300],
        "evidence": {
            "zeek_uids": [],
            "window_start": utc_iso(now - timedelta(seconds=max(1, window_s))),
            "window_end": utc_iso(now),
            "metrics": metrics,
            "src_mac": None,
            "pcap_hint": None,
        },
        "attack": [],
        "ti": None,
        "triage": None,
        "response": None,
    }


def read_tail_lines(path: Path, max_bytes: int = 65536) -> list[str]:
    """Baca bagian akhir file agar hemat RAM meski file log besar."""
    if not path.is_file():
        return []
    size = path.stat().st_size
    with path.open("rb") as f:
        if size > max_bytes:
            f.seek(size - max_bytes)
        data = f.read().decode("utf-8", errors="replace")
    lines = data.splitlines()
    return lines[1:] if size > max_bytes and lines else lines


def check_systemd_service(name: str, expected_netns_ino: int | None) -> tuple[bool, dict]:
    """Cek status systemd dan (jika expected_netns_ino diisi) kecocokan inode namespace."""
    try:
        out = subprocess.check_output(
            ["systemctl", "show", "-p", "ActiveState", "-p", "MainPID", name],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        return False, {"component": name, "reason": "systemctl_error", "error": str(exc)}

    info = {}
    for ln in out.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            info[k] = v.strip()

    state = info.get("ActiveState", "unknown")
    pid = int(info.get("MainPID", "0") or 0)
    if state != "active" or pid <= 0:
        return False, {"component": name, "reason": "service_down", "state": state, "pid": pid}

    if expected_netns_ino is not None:
        ns_path = Path(f"/proc/{pid}/ns/net")
        try:
            proc_ino = os.stat(ns_path).st_ino
        except OSError as exc:
            return False, {"component": name, "reason": "netns_unreadable", "pid": pid, "error": str(exc)}
        if proc_ino != expected_netns_ino:
            return False, {
                "component": name,
                "reason": "wrong_netns",
                "pid": pid,
                "proc_netns_ino": proc_ino,
                "expected_netns_ino": expected_netns_ino,
            }
    return True, {"component": name, "state": state, "pid": pid}


def check_zeek_capture_loss(log_path: Path, max_pct: float, now: datetime) -> tuple[bool, dict]:
    """Cek percent_lost terbaru dari capture_loss.log Zeek."""
    lines = read_tail_lines(log_path)
    for ln in reversed(lines):
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if "percent_lost" in rec:
            pct = float(rec["percent_lost"])
            age_s = now.timestamp() - float(rec.get("ts", now.timestamp()))
            metrics = {
                "component": "zeek",
                "percent_lost": pct,
                "max_capture_loss_pct": max_pct,
                "gaps": rec.get("gaps", 0),
                "acks": rec.get("acks", 0),
                "record_age_s": round(age_s, 1),
            }
            if age_s <= 1800 and pct > max_pct:
                metrics["reason"] = "capture_loss"
                return False, metrics
            return True, metrics
    return True, {"component": "zeek", "percent_lost": None}


def check_suricata_drops(eve_path: Path, max_pct: float) -> tuple[bool, dict]:
    """Cek kernel_drops_delta dari event stats terbaru di eve.json Suricata."""
    lines = read_tail_lines(eve_path)
    for ln in reversed(lines):
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if rec.get("event_type") == "stats":
            cap = rec.get("stats", {}).get("capture", {})
            pkts = int(cap.get("kernel_packets_delta", 0))
            drops = int(cap.get("kernel_drops_delta", 0))
            pct = (drops / pkts * 100.0) if pkts > 0 else 0.0
            metrics = {
                "component": "suricata",
                "kernel_packets_delta": pkts,
                "kernel_drops_delta": drops,
                "drop_pct": round(pct, 3),
                "max_capture_loss_pct": max_pct,
            }
            if pkts > 0 and pct > max_pct:
                metrics["reason"] = "capture_loss"
                return False, metrics
            return True, metrics
    return True, {"component": "suricata", "drop_pct": None}


def check_loki_gap(loki_url: str, max_gap_s: int, now: datetime) -> tuple[bool, dict]:
    """Cek apakah ada log Zeek masuk ke Loki dalam jendela max_log_gap."""
    end_ns = int(now.timestamp() * 1_000_000_000)
    start_ns = int((now.timestamp() - max_gap_s) * 1_000_000_000)
    params = urllib.parse.urlencode(
        {"query": '{job="zeek"}', "limit": 1, "start": start_ns, "end": end_ns}
    )
    url = f"{loki_url.rstrip('/')}/loki/api/v1/query_range?{params}"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return False, {"component": "loki", "reason": "loki_unreachable", "error": str(exc)}

    results = data.get("data", {}).get("result", [])
    has_logs = any(r.get("values") for r in results)
    if not has_logs:
        return False, {"component": "loki_pipeline", "reason": "log_gap", "max_log_gap_s": max_gap_s}
    return True, {"component": "loki_pipeline", "max_log_gap_s": max_gap_s, "has_recent_zeek_log": True}


def check_disk_pct(path: str, max_pct: float) -> tuple[bool, dict]:
    """Cek persentase penggunaan disk."""
    usage = shutil.disk_usage(path)
    used_pct = round(usage.used / usage.total * 100.0, 2)
    metrics = {
        "component": "disk",
        "path": path,
        "used_pct": used_pct,
        "max_disk_used_pct": max_pct,
        "free_gb": round(usage.free / (1024**3), 2),
    }
    if used_pct > max_pct:
        metrics["reason"] = "disk_full"
        return False, metrics
    return True, metrics


def run_checks(args: argparse.Namespace, cfg: dict, now: datetime) -> tuple[list[dict], dict]:
    alerts: list[dict] = []
    status: dict = {"ts": utc_iso(now), "ok": True, "checks": {}}
    sev = cfg["severity"]
    gap_s = parse_duration_s(cfg["max_log_gap"])

    netns_path = Path(args.netns_path)
    expected_ino: int | None = None
    if netns_path.exists():
        expected_ino = os.stat(netns_path).st_ino
    else:
        alerts.append(
            make_pol07_alert(
                now=now,
                window_s=60,
                severity=sev,
                summary=f"Namespace sensor tidak ditemukan di {netns_path}; lab kemungkinan mati",
                metrics={"component": "netns", "reason": "netns_missing", "path": str(netns_path)},
            )
        )

    for svc in SENSOR_SERVICES:
        ok, m = check_systemd_service(svc, expected_ino)
        status["checks"][svc] = {"ok": ok, **m}
        if not ok:
            reason = m.get("reason")
            msg = (
                f"Service {svc} tertinggal di namespace lama (buta tanpa error); perlu restart"
                if reason == "wrong_netns"
                else f"Service sensor {svc} tidak aktif (state={m.get('state', 'unknown')})"
            )
            alerts.append(make_pol07_alert(now=now, window_s=60, severity=sev, summary=msg, metrics=m))

    for svc in PIPELINE_SERVICES:
        ok, m = check_systemd_service(svc, None)
        status["checks"][svc] = {"ok": ok, **m}
        if not ok:
            alerts.append(
                make_pol07_alert(
                    now=now,
                    window_s=60,
                    severity=sev,
                    summary=f"Service pipeline {svc} tidak aktif (state={m.get('state', 'unknown')})",
                    metrics=m,
                )
            )

    ok_z, m_z = check_zeek_capture_loss(Path(args.zeek_capture_loss), cfg["max_capture_loss_pct"], now)
    status["checks"]["zeek_capture_loss"] = {"ok": ok_z, **m_z}
    if not ok_z:
        alerts.append(
            make_pol07_alert(
                now=now,
                window_s=900,
                severity=sev,
                summary=f"Capture loss Zeek {m_z['percent_lost']}% melebihi batas {cfg['max_capture_loss_pct']}%",
                metrics=m_z,
            )
        )

    ok_s, m_s = check_suricata_drops(Path(args.suricata_eve), cfg["max_capture_loss_pct"])
    status["checks"]["suricata_drops"] = {"ok": ok_s, **m_s}
    if not ok_s:
        alerts.append(
            make_pol07_alert(
                now=now,
                window_s=60,
                severity=sev,
                summary=f"Packet drop Suricata {m_s['drop_pct']}% melebihi batas {cfg['max_capture_loss_pct']}%",
                metrics=m_s,
            )
        )

    if not args.skip_loki:
        ok_l, m_l = check_loki_gap(args.loki_url, gap_s, now)
        status["checks"]["loki_gap"] = {"ok": ok_l, **m_l}
        if not ok_l:
            msg = (
                f"Loki di {args.loki_url} tidak dapat dijangkau"
                if m_l.get("reason") == "loki_unreachable"
                else f"Tidak ada log Zeek masuk ke Loki selama {cfg['max_log_gap']} terakhir"
            )
            alerts.append(make_pol07_alert(now=now, window_s=gap_s, severity=sev, summary=msg, metrics=m_l))

    ok_d, m_d = check_disk_pct("/", cfg["max_disk_used_pct"])
    status["checks"]["disk"] = {"ok": ok_d, **m_d}
    if not ok_d:
        alerts.append(
            make_pol07_alert(
                now=now,
                window_s=60,
                severity=sev,
                summary=f"Pemakaian disk / mencapai {m_d['used_pct']}% (batas {cfg['max_disk_used_pct']}%)",
                metrics=m_d,
            )
        )

    status["ok"] = len(alerts) == 0
    status["alert_count"] = len(alerts)
    return alerts, status


def main() -> int:
    p = argparse.ArgumentParser(description="Pemantau kesehatan sensor POL-07")
    p.add_argument("--policy", type=Path, default=Path("/opt/nfw/policy/policy.yaml"))
    p.add_argument("--loki-url", default="http://10.50.0.5:3100")
    p.add_argument("--skip-loki", action="store_true")
    p.add_argument("--netns-path", default="/run/netns/sensor")
    p.add_argument("--zeek-capture-loss", default="/var/log/zeek/current/capture_loss.log")
    p.add_argument("--suricata-eve", default="/var/log/suricata/eve.json")
    p.add_argument("--alerts-out", type=Path, default=None, help="Append alert JSONL ke file ini")
    p.add_argument("--status-out", type=Path, default=None, help="Append status JSONL ke file ini")
    args = p.parse_args()

    now = datetime.now(timezone.utc)
    cfg = load_pol07_config(args.policy)
    alerts, status = run_checks(args, cfg, now)

    if args.status_out:
        args.status_out.parent.mkdir(parents=True, exist_ok=True)
        with args.status_out.open("a", encoding="utf-8") as f:
            f.write(json.dumps(status) + "\n")
    if args.alerts_out and alerts:
        args.alerts_out.parent.mkdir(parents=True, exist_ok=True)
        with args.alerts_out.open("a", encoding="utf-8") as f:
            for a in alerts:
                f.write(json.dumps(a) + "\n")

    for a in alerts:
        print(json.dumps(a))
    if not alerts:
        print(json.dumps({"ok": True, "ts": status["ts"], "disk_used_pct": status["checks"]["disk"]["used_pct"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
