"""Pembuat triage note 4 langkah Week 14 untuk setiap alert (wajib tanpa pengecualian)."""

from __future__ import annotations

import argparse
import copy
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Iterable

from intel.feed import FeedSnapshot, FeedStore
from intel.lookup import ZoneDirectory, enrich_alert
from triage.context import fetch_zeek_from_loki, summarize_zeek_records

DEFAULT_ATTACK_BY_POL: dict[str, list[str]] = {
    "POL-01": ["T1048"],      # Exfiltration Over Alternative Protocol
    "POL-02": ["T1071"],      # Application Layer Protocol
    "POL-03": ["T1071.004"],  # Application Layer Protocol: DNS
    "POL-04": ["T1200"],      # Hardware Additions
    "POL-05": ["T1021"],      # Remote Services
    "POL-06": ["T1071"],      # Application Layer Protocol (C2 / TI hit)
    "POL-07": [],             # Kesehatan sensor (operasional)
}

_SEVERITY_TO_PRIORITY = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4",
}
_ESCALATE_PRIORITY = {"P4": "P3", "P3": "P2", "P2": "P1", "P1": "P1"}


def _format_sessions_step(alert: dict, session_summary: dict | None) -> str:
    ev = alert.get("evidence", {})
    uids = ev.get("zeek_uids") or []
    metrics = ev.get("metrics") or {}

    if session_summary:
        states = ",".join(session_summary["states"]) or "-"
        return (
            f"{session_summary['count']} session Zeek cocok (uid tercatat={len(uids)}, "
            f"bytes_out={session_summary['bytes_out']}, bytes_in={session_summary['bytes_in']}, "
            f"state={states})"
        )

    pol = alert.get("policy_id", "")
    if pol == "POL-07":
        last_at = metrics.get("last_log_at", "tidak diketahui")
        return f"Tidak ada session tercatat (uid={len(uids)}; last_log_at={last_at})"

    parts = [f"uid Zeek={len(uids)}"]
    for key in ("connections", "queries", "attempts", "bytes_out"):
        if key in metrics:
            parts.append(f"{key}={metrics[key]}")
    if uids:
        parts.append(f"sample_uid={uids[0]}")
    return "Ringkasan dari evidence sensor: " + ", ".join(parts)


def _conn_state_pol05(alert: dict) -> str:
    """conn_state untuk POL-05. Detektor zone_matrix menulis list `conn_states`;
    `conn_state` (satu nilai) tetap dibaca untuk alert lama."""
    m = alert.get("evidence", {}).get("metrics", {}) or {}
    states = m.get("conn_states")
    if isinstance(states, list) and states:
        return ",".join(str(s) for s in states)
    return str(m.get("conn_state") or "-")


def _format_host_log_step(alert: dict) -> str:
    pol = alert.get("policy_id", "")
    src_ip = alert.get("src_ip") or "host sumber"
    dst_ip = alert.get("dst_ip") or "tujuan"

    mapping = {
        "POL-01": f"Agen log host belum terpasang di lab; cek jadwal backup/proses pengirim pada {src_ip}",
        "POL-02": f"Agen log host belum terpasang di lab; periksa proses/cron yang menghubungi {dst_ip} di {src_ip}",
        "POL-03": f"Cek log resolver DMZ ({dst_ip}) dan proses pengirim query DNS pada {src_ip}",
        "POL-04": f"Cek daftar perangkat terdaftar (policy/devices.yaml) untuk MAC {alert.get('evidence', {}).get('src_mac') or '-'}",
        "POL-05": f"Cek conn_state firewall ({_conn_state_pol05(alert)}) & layanan pada {src_ip}",
        "POL-06": f"Indikator TI cocok di feed; cek proses jaringan aktif pada {src_ip}",
        "POL-07": "Cek status service zeek-sensor/alloy/suricata, disk df -h, dan dmesg (OOM) di VM-lab",
    }
    return mapping.get(
        pol,
        f"Agen log host belum terpasang; verifikasi aktivitas proses & log pendukung di {src_ip}",
    )


def _decide_priority(alert: dict) -> str:
    base = _SEVERITY_TO_PRIORITY.get(alert.get("severity", "medium"), "P3")
    ti = alert.get("ti") or {}
    ti_match = bool(ti.get("match"))
    critical_zone_high = (
        alert.get("src_zone") == "data"
        and alert.get("severity") == "high"
        and int(alert.get("score", 0)) >= 80
    )
    if ti_match or critical_zone_high:
        return _ESCALATE_PRIORITY[base]
    return base


def _decide_verdict(alert: dict) -> str:
    ti = alert.get("ti") or {}
    if ti.get("match"):
        return "TP"
    if alert.get("policy_id") == "POL-04":
        return "perlu dicek"
    if alert.get("severity") in ("high", "critical") or int(alert.get("score", 0)) >= 70:
        return "TP"
    return "perlu dicek"


def _recommend_action(alert: dict) -> str:
    pol = alert.get("policy_id", "")
    src_ip = alert.get("src_ip") or "host sumber"
    dst_ip = alert.get("dst_ip") or "tujuan"
    src_zone = alert.get("src_zone") or "zona sumber"
    dst_zone = alert.get("dst_zone") or "zona tujuan"
    ti = alert.get("ti") or {}
    indicator = ti.get("indicator") or dst_ip

    mapping = {
        "POL-01": f"Blok sementara akses {src_zone}->{dst_zone} ({dst_ip}) di router rtr dan audit proses/data keluar di {src_ip}",
        "POL-02": f"Blok tujuan {dst_ip} dari {src_zone}, isolasi {src_ip}, dan cari proses C2/beacon",
        "POL-03": f"Blok domain mencurigakan di resolver DMZ ({dst_ip}) dan investigasi host {src_ip}",
        "POL-04": f"Konfirmasi pemilik perangkat {src_ip} di {src_zone}; bila tidak sah, putus akses dan perbarui policy/devices.yaml",
        "POL-05": f"Pastikan aturan blok {src_zone}->{dst_zone} aktif di rtr dan periksa {src_ip} terhadap tanda kompromi",
        "POL-06": f"Blok indikator TI {indicator} di router rtr dan periksa koneksi host {src_ip}",
        "POL-07": "Restart service sensor bermasalah di VM-lab, cek OOM/disk, dan tandai celah waktu sebagai blind spot (replay pcap bila ada)",
    }
    return mapping.get(
        pol,
        f"Verifikasi evidence Zeek dan konfirmasi aktivitas {src_ip} -> {dst_ip} sebelum menerapkan blokir firewall",
    )


def triage_alert(
    alert: dict,
    zeek_records: Iterable[dict] | None = None,
    suricata_note: str | None = None,
) -> dict:
    """Bangun triage note 4 langkah Week 14 & lengkapi tag ATT&CK bila masih kosong."""
    out = copy.deepcopy(alert)
    pol = out.get("policy_id", "POL-XX")

    if not out.get("attack"):
        out["attack"] = list(DEFAULT_ATTACK_BY_POL.get(pol, []))

    summary = out.get("summary") or f"Alert {pol}"
    alert_step = f"[{pol}] {summary}"
    if suricata_note:
        alert_step = f"{alert_step} | Suricata: {suricata_note}"
    else:
        alert_step = f"{alert_step} | Suricata: belum ada korelasi signature"

    session_summary = summarize_zeek_records(out, zeek_records) if zeek_records else None

    out["triage"] = {
        "alert": alert_step,
        "sessions": _format_sessions_step(out, session_summary),
        "host_log": _format_host_log_step(out),
        "decision": _decide_verdict(out),
        "priority": _decide_priority(out),
        "recommended_action": _recommend_action(out),
    }
    return out


def enrich_and_triage(
    alert: dict,
    *,
    snapshot: FeedSnapshot | None = None,
    zones: ZoneDirectory | None = None,
    loki_url: str | None = None,
    zeek_records: Iterable[dict] | None = None,
    now: datetime | None = None,
) -> dict:
    """Pipeline lengkap Orang 4: enrichment TI lalu pembuatan triage note wajib."""
    enriched = enrich_alert(alert, snapshot=snapshot, zones=zones, now=now)
    recs = list(zeek_records) if zeek_records is not None else (
        fetch_zeek_from_loki(enriched, loki_url=loki_url) if loki_url else None
    )
    return triage_alert(enriched, zeek_records=recs)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Perkaya alert JSONL dengan Threat Intel & Triage Note.")
    ap.add_argument("input_jsonl", help="File alert mentah (mis. samples/alerts-mock.jsonl)")
    ap.add_argument("-o", "--output", required=True, help="File output alert final (JSONL)")
    ap.add_argument("--loki-url", default=None, help="Opsional: URL Loki untuk hitung session Zeek")
    args = ap.parse_args(argv)

    snap = FeedStore().load()
    zones = ZoneDirectory()
    lines = Path(args.input_jsonl).read_text(encoding="utf-8").splitlines()
    out_lines: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        raw = json.loads(line)
        final_alert = enrich_and_triage(raw, snapshot=snap, zones=zones, loki_url=args.loki_url)
        out_lines.append(json.dumps(final_alert, ensure_ascii=False))

    Path(args.output).write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    print(f"Selesai memproses {len(out_lines)} alert -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
