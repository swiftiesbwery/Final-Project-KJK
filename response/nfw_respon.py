#!/usr/bin/env python3
"""Lingkaran perbaikan firewall Network Flow Watch (dijalankan di VM-lab sebagai root).

Alur:  alert (sudah di-triage) -> usul -> setujui (manusia) -> terpasang -> uji ulang
        (usulan juga bisa ditolak; yang terpasang bisa dicabut atau kedaluwarsa sendiri)

Tindakan diturunkan dari isi alert, selalu yang paling sempit:
  blok_ip     IP luar (zona internet) diblok dua arah di router      POL-01/02/06
  blok_alur   satu alur src -> dst:port/proto diblok di router        POL-05
  sinkhole    domain dijawab NXDOMAIN oleh resolver DMZ               POL-03
  karantina   frame dari MAC perangkat dibuang di bridge router       POL-04
Blokir di router memakai set nftables dengan timeout, jadi otomatis kedaluwarsa.
Sensor tetap melihat percobaan yang diblok, karena mirror mengambil salinan SEBELUM firewall.

Perintah:
  nfw_respon.py usul <alert.json|alert.jsonl|->   usulkan tindakan untuk alert
  nfw_respon.py daftar                             lihat semua usulan dan statusnya
  nfw_respon.py setujui <alert_id> --oleh NAMA [--durasi 24h]
  nfw_respon.py tolak   <alert_id> --oleh NAMA
  nfw_respon.py cabut   <alert_id> --oleh NAMA      rollback
  nfw_respon.py uji     <alert_id>                  tes ulang: koneksi harus ditolak
  nfw_respon.py kedaluwarsa                         tandai yang habis masa berlakunya
  nfw_respon.py pulihkan                            pasang ulang yang aktif (setelah lab restart)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

STATE = Path(os.environ.get("NFW_RESPON_STATE", "/var/lib/nfw/respon/state.json"))
LOG = Path(os.environ.get("NFW_RESPON_LOG", "/var/log/nfw/respon.jsonl"))
SINKHOLE = Path(os.environ.get("NFW_SINKHOLE_FILE", "/etc/unbound/nfw-sinkhole.conf"))
RESTART_RESOLVER = os.environ.get("NFW_RESOLVER_RESTART", "systemctl restart nfw-resolver")
RESOLVER = "172.16.10.53"

INTERNAL = [ipaddress.ip_network(n) for n in ("192.168.10.0/24", "172.16.10.0/24", "172.16.20.0/24")]
# IP yang tidak boleh pernah diblok: memblokirnya memutus seluruh lab, bukan satu ancaman
DILINDUNGI = {ipaddress.ip_address(a) for a in ("203.0.113.1", "10.255.0.1", "10.255.0.2", RESOLVER)}
DURASI = re.compile(r"^(\d+)([smhd])$")
DETIK = {"s": 1, "m": 60, "h": 3600, "d": 86400}

NFT_INET = """
table inet nfw_respon {
    set blok_ip { type ipv4_addr; flags timeout; }
    set blok_alur { type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags timeout; }
    chain forward {
        type filter hook forward priority filter - 10; policy accept;
        ip saddr @blok_ip counter drop comment "respon: blok_ip (dari)"
        ip daddr @blok_ip counter drop comment "respon: blok_ip (ke)"
        ip saddr . ip daddr . meta l4proto . th dport @blok_alur counter drop comment "respon: blok_alur"
    }
}
"""
NFT_BRIDGE = """
table bridge nfw_respon {
    set karantina_mac { type ether_addr; flags timeout; }
    chain pre {
        type filter hook prerouting priority filter; policy accept;
        ether saddr @karantina_mac counter drop comment "respon: karantina MAC"
    }
}
"""


# ---------- utilitas ----------
def sekarang() -> float:
    return time.time()


def iso(t: float | None) -> str | None:
    return None if t is None else datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detik(teks: str) -> int:
    m = DURASI.match(teks.strip())
    if not m:
        sys.exit(f"durasi tidak valid: {teks!r} (contoh: 30m, 24h, 7d)")
    return int(m.group(1)) * DETIK[m.group(2)]


def internal(ip) -> bool:
    return any(ip in n for n in INTERNAL)


def jalan(*cmd, cek=True, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=cek, capture_output=True, text=True, **kw)


def nft(*args, ns="rtr", cek=True):
    return jalan("ip", "netns", "exec", ns, "nft", *args, cek=cek)


def muat() -> dict:
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}


def simpan(state: dict):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, STATE)


def catat(peristiwa: str, entri: dict, **detail):
    """Jejak audit append-only: setiap perubahan status tercatat dengan siapa dan kapan."""
    LOG.parent.mkdir(parents=True, exist_ok=True)
    baris = {"ts": iso(sekarang()), "peristiwa": peristiwa, "alert_id": entri["alert_id"],
             "policy_id": entri["policy_id"], "aksi": entri["aksi"], "target": entri["target"],
             "status": entri["status"], **detail}
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(baris, ensure_ascii=False) + "\n")


def response_field(e: dict) -> dict:
    """Bentuk field `response` sesuai schema/alert.schema.json."""
    return {"proposed_rule": e["aturan"], "status": e["status"], "approved_by": e.get("oleh"),
            "applied_at": iso(e.get("applied_at")), "expires_at": iso(e.get("expires_at"))}


# ---------- dari alert ke usulan ----------
def usulan_dari_alert(a: dict) -> dict | None:
    """Kembalikan usulan tindakan paling sempit, atau None (dengan alasan di stderr)."""
    pid, aid = a.get("policy_id"), a.get("id")
    triage = a.get("triage") or {}
    keputusan = triage.get("decision")
    if keputusan is None:
        print(f"[{aid}] dilewati: belum di-triage (field triage kosong)", file=sys.stderr)
        return None
    if keputusan == "FP":
        print(f"[{aid}] dilewati: triage FP. Pertimbangkan allowlist (dengan reason) di policy.yaml, "
              f"bukan blokir.", file=sys.stderr)
        return None

    m = (a.get("evidence") or {}).get("metrics") or {}
    src = ipaddress.ip_address(a["src_ip"]) if a.get("src_ip") else None
    dst = ipaddress.ip_address(a["dst_ip"]) if a.get("dst_ip") else None

    if pid == "POL-03":
        dom = str(m.get("domain") or "").strip(".").lower()
        if not dom or "." not in dom:
            print(f"[{aid}] POL-03 tanpa metrics.domain yang valid", file=sys.stderr)
            return None
        aksi, target, aturan = "sinkhole", dom, f'unbound local-zone: "{dom}." always_nxdomain'
    elif pid == "POL-04":
        mac = str((a.get("evidence") or {}).get("src_mac") or m.get("mac") or "").lower()
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            print(f"[{aid}] POL-04 tanpa MAC yang valid", file=sys.stderr)
            return None
        aksi, target, aturan = "karantina", mac, f"bridge rtr: ether saddr {mac} drop"
    elif pid == "POL-05":
        proto, port = m.get("proto"), m.get("dst_port")
        if proto not in ("tcp", "udp") or port is None or not (src and dst):
            print(f"[{aid}] POL-05 hanya bisa diblok per alur untuk tcp/udp", file=sys.stderr)
            return None
        target = f"{src} . {dst} . {proto} . {int(port)}"
        aksi, aturan = "blok_alur", f"rtr: ip saddr {src} ip daddr {dst} {proto} dport {int(port)} drop"
    elif pid in ("POL-01", "POL-02", "POL-06"):
        luar = [ip for ip in (dst, src) if ip is not None and not internal(ip)]
        if not luar:
            print(f"[{aid}] {pid}: tidak ada IP luar untuk diblok (blok host internal pakai karantina)",
                  file=sys.stderr)
            return None
        ip = luar[0]
        if ip in DILINDUNGI:
            print(f"[{aid}] {ip} dilindungi (memblokirnya memutus seluruh lab)", file=sys.stderr)
            return None
        aksi, target, aturan = "blok_ip", str(ip), f"rtr: ip saddr/daddr {ip} drop (dua arah)"
    else:
        print(f"[{aid}] {pid}: tidak ada tindakan firewall untuk policy ini", file=sys.stderr)
        return None

    return {"alert_id": aid, "policy_id": pid, "aksi": aksi, "target": target, "aturan": aturan,
            "status": "proposed", "dibuat": sekarang(), "src_ip": a.get("src_ip"),
            "dst_ip": a.get("dst_ip"), "port": m.get("dst_port"), "triage": keputusan,
            "ringkasan": a.get("summary", "")[:200]}


# ---------- memasang dan mencabut ----------
def siapkan_tabel():
    if nft("list", "table", "inet", "nfw_respon", cek=False).returncode != 0:
        jalan("ip", "netns", "exec", "rtr", "nft", "-f", "-", input=NFT_INET)
    if nft("list", "table", "bridge", "nfw_respon", cek=False).returncode != 0:
        jalan("ip", "netns", "exec", "rtr", "nft", "-f", "-", input=NFT_BRIDGE)


def tulis_sinkhole(state: dict, restart: bool = True):
    aktif = sorted({e["target"] for e in state.values() if e["aksi"] == "sinkhole" and e["status"] == "applied"})
    isi = "# DIHASILKAN nfw_respon.py. Domain yang di-sinkhole oleh lingkaran perbaikan.\nserver:\n"
    isi += "".join(f'    local-zone: "{d}." always_nxdomain\n' for d in aktif)
    SINKHOLE.parent.mkdir(parents=True, exist_ok=True)
    SINKHOLE.write_text(isi, encoding="utf-8")
    if restart:
        jalan(*RESTART_RESOLVER.split())


def pasang(e: dict, sisa: int, state: dict):
    siapkan_tabel()
    if e["aksi"] == "blok_ip":
        nft("add", "element", "inet", "nfw_respon", "blok_ip", f"{{ {e['target']} timeout {sisa}s }}")
    elif e["aksi"] == "blok_alur":
        nft("add", "element", "inet", "nfw_respon", "blok_alur", f"{{ {e['target']} timeout {sisa}s }}")
    elif e["aksi"] == "karantina":
        nft("add", "element", "bridge", "nfw_respon", "karantina_mac", f"{{ {e['target']} timeout {sisa}s }}")
    elif e["aksi"] == "sinkhole":
        tulis_sinkhole(state)


def lepas(e: dict, state: dict):
    tabel = {"blok_ip": ("inet", "blok_ip"), "blok_alur": ("inet", "blok_alur"),
             "karantina": ("bridge", "karantina_mac")}
    if e["aksi"] in tabel:
        fam, nama = tabel[e["aksi"]]
        nft("delete", "element", fam, "nfw_respon", nama, f"{{ {e['target']} }}", cek=False)
    elif e["aksi"] == "sinkhole":
        tulis_sinkhole(state)


# ---------- uji ulang ----------
def ns_milik_ip(ip: str) -> str | None:
    for baris in jalan("ip", "netns", "list").stdout.splitlines():
        ns = baris.split()[0]
        out = jalan("ip", "-n", ns, "-4", "-o", "addr", "show", cek=False).stdout
        if re.search(rf"inet {re.escape(ip)}/", out):
            return ns
    return None


def ns_milik_mac(mac: str) -> str | None:
    for baris in jalan("ip", "netns", "list").stdout.splitlines():
        ns = baris.split()[0]
        if f"link/ether {mac} " in jalan("ip", "-n", ns, "-o", "link", "show", cek=False).stdout:
            return ns
    return None


def hitungan(fam: str, chain: str) -> int:
    out = nft("list", "chain", fam, "nfw_respon", chain, cek=False).stdout
    return sum(int(x) for x in re.findall(r"counter packets (\d+)", out))


def uji_ulang(e: dict) -> tuple[bool, str]:
    if e["aksi"] in ("blok_ip", "blok_alur"):
        dalam = [ip for ip in (e["src_ip"], e["dst_ip"]) if ip and internal(ipaddress.ip_address(ip))]
        if e["aksi"] == "blok_ip":
            if not dalam:
                return False, "tidak ada host internal di alert untuk menguji"
            asal, tujuan, port, proto = dalam[0], e["target"], int(e.get("port") or 443), "tcp"
        else:
            asal, tujuan, proto, port = e["target"].split(" . ")[0], e["target"].split(" . ")[1], \
                e["target"].split(" . ")[2], int(e["target"].split(" . ")[3])
        ns = ns_milik_ip(asal)
        if not ns:
            return False, f"host {asal} tidak ada di lab (dicabut?), tidak bisa diuji"
        sebelum = hitungan("inet", "forward")
        alat = f"echo > /dev/{proto}/{tujuan}/{port}"
        r = jalan("ip", "netns", "exec", ns, "timeout", "4", "bash", "-c", alat, cek=False)
        if proto == "udp":
            time.sleep(0.5)
        bertambah = hitungan("inet", "forward") - sebelum
        ditolak = (r.returncode != 0 or proto == "udp") and bertambah > 0
        return ditolak, (f"{asal} ({ns}) -> {tujuan}:{port}/{proto}: "
                         f"{'GAGAL tersambung' if r.returncode else 'tersambung'}, "
                         f"paket dibuang firewall respon +{bertambah}")
    if e["aksi"] == "sinkhole":
        ns = ns_milik_ip(e["src_ip"]) if e.get("src_ip") else None
        ns = ns or "office"
        nama = f"uji{int(sekarang())}.{e['target']}"
        out = jalan("ip", "netns", "exec", ns, "dig", "+time=2", "+tries=1", f"@{RESOLVER}", nama,
                    cek=False).stdout
        nx = "status: NXDOMAIN" in out
        return nx, f"{ns}: {nama} -> {'NXDOMAIN (di-sinkhole)' if nx else 'masih dijawab'}"
    if e["aksi"] == "karantina":
        ns = ns_milik_mac(e["target"])
        if not ns:
            return False, f"perangkat {e['target']} sudah tidak tercolok, tidak bisa diuji"
        sebelum = hitungan("bridge", "pre")
        alamat = jalan("ip", "-n", ns, "-4", "-o", "addr", "show", "scope", "global", cek=False).stdout
        m = re.search(r"inet (\d+\.\d+\.\d+)\.\d+/", alamat)
        if not m:
            return False, f"{ns} tidak punya alamat IPv4, tidak bisa diuji"
        gerbang = f"{m.group(1)}.1"
        r = jalan("ip", "netns", "exec", ns, "ping", "-c", "2", "-W", "1", gerbang, cek=False)
        bertambah = hitungan("bridge", "pre") - sebelum
        return (r.returncode != 0 and bertambah > 0), (
            f"{ns} ping {gerbang}: {'gagal' if r.returncode else 'berhasil'}, frame dibuang +{bertambah}")
    return False, "aksi tidak dikenal"


# ---------- perintah ----------
def cmd_usul(args):
    sumber = sys.stdin if args.alert == "-" else open(args.alert, encoding="utf-8")
    teks = sumber.read().strip()
    alerts = [json.loads(teks)] if teks.startswith("{") and "\n{" not in teks else \
        [json.loads(b) for b in teks.splitlines() if b.strip()]
    state = muat()
    for a in alerts:
        if a.get("id") in state:
            print(f"[{a['id']}] sudah ada usulan (status {state[a['id']]['status']})", file=sys.stderr)
            continue
        e = usulan_dari_alert(a)
        if e is None:
            continue
        state[e["alert_id"]] = e
        catat("diusulkan", e)
        print(f"[{e['alert_id']}] {e['policy_id']} -> {e['aksi']} {e['target']}\n    aturan: {e['aturan']}\n"
              f"    setujui: nfw_respon.py setujui {e['alert_id']} --oleh <nama>")
    simpan(state)


def ambil(state, aid):
    if aid not in state:
        sys.exit(f"tidak ada usulan untuk alert {aid}")
    return state[aid]


def cmd_setujui(args):
    state = muat()
    e = ambil(state, args.alert_id)
    if e["status"] != "proposed":
        sys.exit(f"status {e['status']}: hanya usulan berstatus proposed yang bisa disetujui")
    durasi = detik(args.durasi)
    e.update(status="approved", oleh=args.oleh)
    catat("disetujui", e, oleh=args.oleh)
    e.update(status="applied", applied_at=sekarang(), expires_at=sekarang() + durasi)
    try:
        pasang(e, durasi, state)
    except subprocess.CalledProcessError as err:
        e.update(status="approved", applied_at=None, expires_at=None)
        simpan(state)
        sys.exit(f"GAGAL memasang: {err.stderr or err}")
    simpan(state)
    catat("dipasang", e, oleh=args.oleh, berlaku_sampai=iso(e["expires_at"]))
    print(f"terpasang: {e['aksi']} {e['target']} sampai {iso(e['expires_at'])}\n"
          f"uji ulang: nfw_respon.py uji {e['alert_id']}")


def cmd_tolak(args):
    state = muat()
    e = ambil(state, args.alert_id)
    if e["status"] != "proposed":
        sys.exit(f"status {e['status']}: hanya usulan berstatus proposed yang bisa ditolak")
    e.update(status="rejected", oleh=args.oleh)
    simpan(state)
    catat("ditolak", e, oleh=args.oleh)
    print(f"ditolak: {e['alert_id']}")


def cmd_cabut(args):
    state = muat()
    e = ambil(state, args.alert_id)
    if e["status"] != "applied":
        sys.exit(f"status {e['status']}: hanya yang sedang terpasang (applied) yang bisa dicabut")
    e["status"] = "rolled_back"
    lepas(e, state)
    simpan(state)
    catat("dicabut", e, oleh=args.oleh)
    print(f"dicabut: {e['aksi']} {e['target']}")


def cmd_uji(args):
    state = muat()
    e = ambil(state, args.alert_id)
    if e["status"] != "applied":
        sys.exit(f"status {e['status']}: uji ulang hanya untuk yang sedang terpasang")
    lolos, keterangan = uji_ulang(e)
    catat("uji_ulang", e, lolos=lolos, keterangan=keterangan)
    print(f"{'PASS' if lolos else 'FAIL'} {keterangan}")
    sys.exit(0 if lolos else 1)


def cmd_kedaluwarsa(args, restart: bool = True):
    state, ubah = muat(), False
    for e in state.values():
        if e["status"] == "applied" and e.get("expires_at") and e["expires_at"] <= sekarang():
            e["status"] = "expired"
            ubah = True
            if e["aksi"] == "sinkhole":
                tulis_sinkhole(state, restart=restart)
            catat("kedaluwarsa", e)
            print(f"kedaluwarsa: {e['aksi']} {e['target']}")
    if ubah:
        simpan(state)


def cmd_pulihkan(args):
    """Setelah lab di-restart, tabel nft di namespace rtr hilang. Pasang ulang yang masih aktif.

    Dipanggil dari lab-up (lewat fw-apply.sh) saat nfw-lab.service sedang start, jadi di sini
    TIDAK BOLEH me-restart nfw-resolver: resolver menunggu nfw-lab selesai, nfw-lab menunggu
    perintah ini selesai -> saling tunggu. Sinkhole tidak perlu dipasang ulang: filenya ada di
    disk dan dibaca resolver saat ia menyala setelah lab.
    """
    cmd_kedaluwarsa(args, restart=False)
    state = muat()
    for e in state.values():
        if e["status"] == "applied" and e["aksi"] != "sinkhole":
            sisa = int(e["expires_at"] - sekarang())
            if sisa > 0:
                pasang(e, sisa, state)
                print(f"dipulihkan: {e['aksi']} {e['target']} (sisa {sisa}s)")


def cmd_daftar(args):
    state = muat()
    if not state:
        print("belum ada usulan")
    for e in sorted(state.values(), key=lambda x: x["dibuat"]):
        print(f"{e['alert_id']:22} {e['policy_id']} {e['status']:11} {e['aksi']:9} {e['target']}"
              f"  {('s/d ' + iso(e['expires_at'])) if e.get('expires_at') and e['status'] == 'applied' else ''}")


def main():
    p = argparse.ArgumentParser(description="Lingkaran perbaikan firewall NFW")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("usul").add_argument("alert")
    sub.add_parser("daftar")
    s = sub.add_parser("setujui"); s.add_argument("alert_id"); s.add_argument("--oleh", required=True)
    s.add_argument("--durasi", default="24h")
    for nama in ("tolak", "cabut"):
        s = sub.add_parser(nama); s.add_argument("alert_id"); s.add_argument("--oleh", required=True)
    sub.add_parser("uji").add_argument("alert_id")
    sub.add_parser("kedaluwarsa")
    sub.add_parser("pulihkan")
    args = p.parse_args()
    globals()[f"cmd_{args.cmd}"](args)


if __name__ == "__main__":
    main()
