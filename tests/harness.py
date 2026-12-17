#!/usr/bin/env python3
"""Test harness Network Flow Watch (Orang 5).

Mencocokkan "kunci jawaban" dengan "jawaban" engine (konsep Week 14: Four Outcomes of Every Alert):
  - kunci jawaban : run log skrip kartu (/var/log/nfw-scenarios/runs.jsonl) -> serangan yang SENGAJA dipicu
                    + catatan generator (/var/log/nfw-generator/activity.jsonl) -> aktivitas sah mirip serangan
  - jawaban       : alert engine (file JSONL; sekarang alert tiruan, nanti ekspor dari Loki {job="nfw-alert"})

Hasil per tes:
  TP  serangan dipicu dan alert POL yang benar muncul dari host yang benar dalam batas waktu
  FN  serangan dipicu tapi tidak ada alert sampai batas waktu habis
  FP  ada alert yang tidak dipicu tes mana pun (mis. health check generator dianggap beaconing)
  TN  aktivitas sah mirip serangan (lookalike generator) yang memang tidak menghasilkan alert

Juga: waktu deteksi (alert pertama - mulai tes) dan cek setiap alert punya triage (syarat "a note per alert").
Exit code 1 kalau ada FN, FP, atau alert tanpa triage -> bisa dipakai sebagai "tes gagal".

Contoh:
  python3 tests/harness.py --runs runs.jsonl --alerts alerts.jsonl --activity activity.jsonl --out hasil.md
  python3 tests/harness.py --runs runs.jsonl --mock-alerts mock.jsonl   # buat alert tiruan dari run log
"""
import argparse
import json
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Batas waktu tunggu alert setelah tes selesai, per POL (detik).
# conn.log muncul +-30 dtk setelah koneksi ditutup, lalu Alloy -> Loki -> engine (jendela agregasi 5m).
TIMEOUT_S = {"POL-01": 900, "POL-02": 600, "POL-03": 600, "POL-04": 300, "POL-05": 300}
DEFAULT_TIMEOUT_S = 600
# Rentang waktu sekitar aktivitas lookalike generator yang dianggap "penyebab" sebuah FP.
LOOKALIKE_WINDOW_S = 900

GEN_HOST_IP = {"office": "192.168.10.50", "office2": "192.168.10.51", "office3": "192.168.10.52",
               "dmz": "172.16.10.10", "data": "172.16.20.10"}
# Alert dari IP ini untuk POL yang sama dianggap bagian dari tes yang sama, bukan FP:
# query DNS smuggling diteruskan resolver ke DNS penyerang, jadi engine juga melihat resolver -> penyerang.
RELATED_SRC = {"POL-03": {"172.16.10.53"}}
POLICIES = ["POL-01", "POL-02", "POL-03", "POL-04", "POL-05", "POL-06", "POL-07"]
# Indikator threat intel lab (feed lokal milik Arfa). Kartu yang menyentuh indikator ini SEHARUSNYA juga
# memicu POL-06; alert POL-06 itu deteksi sekunder yang benar, bukan FP.
ROOT = Path(__file__).resolve().parent.parent


def _baca_feed(nama):
    p = ROOT / "intel" / nama
    if not p.exists():
        return set()
    return {b.strip().lower() for b in p.read_text().splitlines() if b.strip() and not b.startswith("#")}


TI_IPS = _baca_feed("local_feed.txt")
TI_DOMAINS = _baca_feed("local_domains.txt")


def dst_ip(test):
    """IP tujuan dari field dst run log ('203.0.113.66:80' -> '203.0.113.66'; '-' -> None)."""
    d = (test.get("dst") or "").rsplit(":", 1)[0]
    return d if d.count(".") == 3 else None


def ti_expected(test):
    """True kalau tes menyentuh indikator TI lab (IP tujuan atau domain kartu DNS)."""
    dom = str((test.get("extra") or {}).get("domain") or "").lower()
    return (dst_ip(test) or "") in TI_IPS or any(dom == d or dom.endswith("." + d) for d in TI_DOMAINS if dom)


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)


def read_jsonl(path):
    out = []
    if not path:
        return out
    p = Path(path)
    if not p.exists():
        print(f"peringatan: {path} tidak ada, dilewati", file=sys.stderr)
        return out
    for n, line in enumerate(p.read_text().splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            print(f"peringatan: {path}:{n} bukan JSON, dilewati", file=sys.stderr)
    return out


def load_tests(runs, since=None):
    """Gabungkan baris start/end per test_id."""
    tests = {}
    for r in runs:
        t = tests.setdefault(r["test_id"], {"test_id": r["test_id"], "pol": r["expect_pol"],
                                            "card": r["card"], "host": r["host"],
                                            "src_ip": r.get("src_ip"), "dst": r.get("dst"),
                                            "extra": {}})
        if r.get("src_ip") and not t.get("src_ip"):
            t["src_ip"] = r["src_ip"]          # mis. IP perangkat baru dari event "device"
        if r["event"] == "start":
            t["start"] = ts(r["ts"])
            t["extra"] = r.get("extra") or {}
        elif r["event"] == "end":
            t["end"] = ts(r["ts"])
            t["status"] = (r.get("extra") or {}).get("status", "?")
    result = [t for t in tests.values() if "start" in t]
    for t in result:
        t.setdefault("end", t["start"])
        t.setdefault("status", "berjalan")
    if since:
        result = [t for t in result if t["start"] >= since]
    return sorted(result, key=lambda t: t["start"])


def match(tests, alerts, now):
    used = set()
    rows = []
    for t in tests:
        limit = t["end"] + timedelta(seconds=TIMEOUT_S.get(t["pol"], DEFAULT_TIMEOUT_S))
        tujuan = dst_ip(t)
        cands = [(i, a) for i, a in enumerate(alerts)
                 if a.get("policy_id") == t["pol"]
                 and t["start"] - timedelta(seconds=5) <= ts(a["ts"]) <= limit
                 and (t["src_ip"] is None or a.get("src_ip") == t["src_ip"])
                 # tujuan juga harus cocok, supaya dua tes dari host yang sama tidak berbagi alert
                 and (tujuan is None or a.get("dst_ip") in (None, tujuan))]
        related = [i for i, a in enumerate(alerts)
                   if a.get("policy_id") == t["pol"] and a.get("src_ip") in RELATED_SRC.get(t["pol"], ())
                   and t["start"] - timedelta(seconds=5) <= ts(a["ts"]) <= limit]
        used.update(related)
        # Deteksi sekunder POL-06: tes menyentuh indikator TI -> alert POL-06 dari host tes (atau resolver
        # untuk kartu DNS) ke tujuan tes / resolver, di jendela tes yang sama.
        ti_hits = []
        if ti_expected(t) and t["pol"] != "POL-06":
            asal = {t["src_ip"]} | RELATED_SRC.get(t["pol"], set())
            ti_hits = [i for i, a in enumerate(alerts)
                       if a.get("policy_id") == "POL-06" and a.get("src_ip") in asal
                       and t["start"] - timedelta(seconds=5) <= ts(a["ts"]) <= limit]
            used.update(ti_hits)
        t = {**t, "related": len(related), "ti_expected": ti_expected(t) and t["pol"] != "POL-06",
             "ti_alerts": [alerts[i].get("id") for i in ti_hits]}
        if cands:
            for i, _ in cands:
                used.add(i)
            first = min(cands, key=lambda c: ts(c[1]["ts"]))[1]
            rows.append({**t, "outcome": "TP", "alert_id": first.get("id"),
                         "severity": first.get("severity"),
                         "detect_s": round((ts(first["ts"]) - t["start"]).total_seconds())})
        elif t["status"] == "aborted":
            rows.append({**t, "outcome": "DIBATALKAN", "alert_id": None, "severity": None, "detect_s": None})
        elif now < limit:
            rows.append({**t, "outcome": "MENUNGGU", "alert_id": None, "severity": None, "detect_s": None})
        else:
            rows.append({**t, "outcome": "FN", "alert_id": None, "severity": None, "detect_s": None})
    leftovers = [a for i, a in enumerate(alerts) if i not in used]
    return rows, leftovers


def classify_lookalikes(activity, leftovers, window_start, window_end):
    """Lookalike generator: TN kalau tidak ada alert POL-nya dari host itu, FP kalau ada."""
    groups = defaultdict(list)  # (pol, host) -> [waktu]
    for a in activity:
        if a.get("kind") != "lookalike" or a.get("pol") in (None, "-"):
            continue
        t = ts(a["ts"])
        if window_start <= t <= window_end:
            groups[(a["pol"], a["host"])].append(t)
    rows, explained = [], set()
    for (pol, host), times in sorted(groups.items()):
        ip = GEN_HOST_IP.get(host)
        hits = [i for i, al in enumerate(leftovers)
                if al.get("policy_id") == pol and al.get("src_ip") == ip
                and min(times) - timedelta(seconds=LOOKALIKE_WINDOW_S) <= ts(al["ts"])
                <= max(times) + timedelta(seconds=LOOKALIKE_WINDOW_S)]
        explained.update(hits)
        rows.append({"pol": pol, "host": host, "src_ip": ip, "events": len(times),
                     "outcome": "FP" if hits else "TN",
                     "alert_id": leftovers[hits[0]].get("id") if hits else None})
    unexplained = [a for i, a in enumerate(leftovers) if i not in explained]
    return rows, unexplained


def triage_missing(alerts):
    return [a.get("id") for a in alerts if not a.get("triage")]


def run_validator(alerts_path):
    v = Path(__file__).resolve().parent.parent / "tools" / "validate_alerts.py"
    if not alerts_path or not v.exists():
        return None, "validate_alerts.py tidak ditemukan, dilewati"
    p = subprocess.run([sys.executable, str(v), "--final", alerts_path], capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def make_mock(tests, path, delay_s=60):
    """Alert tiruan sesuai skema, satu per tes, untuk menguji logika harness sebelum engine jadi."""
    with open(path, "w") as f:
        for n, t in enumerate(tests, 1):
            at = t["end"] + timedelta(seconds=delay_s)
            a = {"id": f"a-mock-{n:04d}", "ts": at.strftime("%Y-%m-%dT%H:%M:%SZ"), "policy_id": t["pol"],
                 "detector": t["card"], "severity": "high", "score": 80,
                 "src_ip": t["src_ip"], "dst_ip": (t["dst"] or "").split(":")[0] or None,
                 "src_zone": "office", "dst_zone": "internet",
                 "summary": f"ALERT TIRUAN untuk {t['test_id']}",
                 "evidence": {"zeek_uids": [], "window_start": t["start"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                              "window_end": at.strftime("%Y-%m-%dT%H:%M:%SZ"), "metrics": {"mock": True}},
                 "attack": [], "ti": None,
                 "triage": {"alert": "tiruan", "sessions": "tiruan", "host_log": "tiruan",
                            "decision": "TP", "priority": "P2", "recommended_action": "tiruan"},
                 "response": None}
            f.write(json.dumps(a) + "\n")
    print(f"{len(tests)} alert tiruan ditulis ke {path}")


def report(rows, look, unexplained, missing, validator, alerts_n):
    L = []
    L.append(f"# Hasil harness Network Flow Watch\n\nDibuat: {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%SZ} "
             f"(UTC). Alert dibaca: {alerts_n}.\n")
    m = {p: {"TP": 0, "FN": 0, "FP": 0, "TN": 0} for p in POLICIES}
    for r in rows:
        if r["outcome"] in ("TP", "FN"):
            m[r["pol"]][r["outcome"]] += 1
        if r.get("ti_expected") and r["outcome"] in ("TP", "FN"):
            m["POL-06"]["TP" if r["ti_alerts"] else "FN"] += 1
    for r in look:
        m.setdefault(r["pol"], {"TP": 0, "FN": 0, "FP": 0, "TN": 0})[r["outcome"]] += 1
    for a in unexplained:
        m.setdefault(a.get("policy_id", "?"), {"TP": 0, "FN": 0, "FP": 0, "TN": 0})["FP"] += 1
    times = defaultdict(list)
    for r in rows:
        if r["detect_s"] is not None:
            times[r["pol"]].append(r["detect_s"])
    L.append("## Matriks per policy\n\n| Policy | TP | FN | FP | TN | Waktu deteksi (dtk, min/maks) |\n|---|---|---|---|---|---|")
    for p, v in m.items():
        t = times.get(p)
        L.append(f"| {p} | {v['TP']} | {v['FN']} | {v['FP']} | {v['TN']} | "
                 f"{f'{min(t)} / {max(t)}' if t else '-'} |")
    L.append("\n## Tes skenario (serangan yang dipicu)\n\n| ID tes | Policy | Kartu | Host | Hasil | Alert | Severity | Deteksi (dtk) | Alert terkait |\n|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        L.append(f"| {r['test_id']} | {r['pol']} | {r['card']} | {r['host']} | **{r['outcome']}** | "
                 f"{r['alert_id'] or '-'} | {r['severity'] or '-'} | {r['detect_s'] if r['detect_s'] is not None else '-'} | {r.get('related', 0)} |")
    sek = [r for r in rows if r.get("ti_expected")]
    if sek:
        L.append("\n## Deteksi sekunder POL-06 (kartu menyentuh indikator threat intel lab)\n\n"
                 "Dihitung di baris POL-06 matriks. FN di sini bisa juga akibat cooldown 10 menit (policy+src+dst).\n\n"
                 "| ID tes | Kartu | Tujuan | Alert POL-06 |\n|---|---|---|---|")
        for r in sek:
            L.append(f"| {r['test_id']} | {r['card']} | {r['dst']} | {', '.join(r['ti_alerts']) or '**tidak ada**'} |")
    L.append("\n## Aktivitas sah mirip serangan (generator)\n\n| Policy | Host | Jumlah kejadian | Hasil | Alert |\n|---|---|---|---|---|")
    for r in look:
        L.append(f"| {r['pol']} | {r['host']} | {r['events']} | **{r['outcome']}** | {r['alert_id'] or '-'} |")
    if not look:
        L.append("| - | - | - | (tidak ada data generator di rentang ini) | - |")
    if unexplained:
        L.append("\n## Alert tanpa tes penyebab (FP, perlu triage)\n\n| Alert | Policy | Src | Waktu |\n|---|---|---|---|")
        for a in unexplained:
            L.append(f"| {a.get('id')} | {a.get('policy_id')} | {a.get('src_ip')} | {a.get('ts')} |")
    L.append("\n## Triage (syarat: a note per alert)\n")
    L.append(f"Alert tanpa triage: **{len(missing)}**" + (f" ({', '.join(map(str, missing))})" if missing else ""))
    if validator[0] is not None:
        L.append(f"\n`validate_alerts.py --final`: {'LOLOS' if validator[0] == 0 else 'GAGAL'}\n\n```\n{validator[1][-1500:]}\n```")
    else:
        L.append(f"\n{validator[1]}")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", default="/var/log/nfw-scenarios/runs.jsonl")
    ap.add_argument("--alerts", help="file JSONL alert (tiruan atau ekspor Loki)")
    ap.add_argument("--activity", default="/var/log/nfw-generator/activity.jsonl")
    ap.add_argument("--since", help="hanya tes mulai waktu ini (ISO UTC), mis. 2026-12-16T09:00:00Z")
    ap.add_argument("--until", help="akhir jendela penilaian (ISO UTC). Wajib untuk uji pasif tanpa tes kartu "
                                    "(hanya lookalike generator + alert tanpa penyebab); default: akhir tes terakhir + timeout")
    ap.add_argument("--out", help="tulis laporan Markdown ke file ini")
    ap.add_argument("--skip-mock", action="store_true", help="abaikan alert ber-id a-mock-* (alert asli saja)")
    ap.add_argument("--mock-alerts", metavar="FILE", help="buat alert tiruan dari run log lalu keluar")
    a = ap.parse_args()

    since = ts(a.since) if a.since else None
    until = ts(a.until) if a.until else None
    tests = load_tests(read_jsonl(a.runs), since)
    if until:
        tests = [t for t in tests if t["start"] <= until]
    if not tests and not (since and until):
        sys.exit("tidak ada tes di run log. Jalankan skrip kartu dulu (atau beri --since dan --until untuk uji pasif).")
    if a.mock_alerts:
        make_mock(tests, a.mock_alerts)
        return

    win_start = since or tests[0]["start"]
    win_end = until or max(t["end"] for t in tests) + timedelta(seconds=max(TIMEOUT_S.values()))
    raw = [x for x in read_jsonl(a.alerts) if x.get("ts")]
    if a.skip_mock:
        raw = [x for x in raw if not str(x.get("id", "")).startswith("a-mock")]
    alerts = sorted([x for x in raw if win_start - timedelta(seconds=5) <= ts(x["ts"]) <= win_end],
                    key=lambda x: x["ts"])
    dropped = len(raw) - len(alerts)
    if dropped:
        print(f"info: {dropped} alert di luar jendela uji {win_start:%H:%M}-{win_end:%H:%M}Z diabaikan",
              file=sys.stderr)
    now = datetime.now(timezone.utc)
    rows, leftovers = match(tests, alerts, now)
    look, unexplained = classify_lookalikes(read_jsonl(a.activity), leftovers, win_start, win_end)
    missing = triage_missing(alerts)
    validator = run_validator(a.alerts)

    md = report(rows, look, unexplained, missing, validator, len(alerts))
    print(md)
    if a.out:
        Path(a.out).write_text(md)
        print(f"laporan ditulis ke {a.out}", file=sys.stderr)

    bad = any(r["outcome"] == "FN" for r in rows) or any(r["outcome"] == "FP" for r in look) \
        or unexplained or missing or (validator[0] not in (None, 0))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
