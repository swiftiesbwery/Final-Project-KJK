#!/usr/bin/env python3
"""Ubah zones.yaml#allowed_flows menjadi firewall nftables untuk router lab (namespace rtr).

Pakai: gen-rtr-fw.py <zones.yaml> <audit|enforce>  > rtr-fw.nft

- audit  : pelanggaran hanya dihitung (counter), trafik tetap lewat.
- enforce: pelanggaran dihitung lalu di-drop.
Zona "internet" (default_public_zone) ditulis sebagai "bukan zona internal", jadi IP publik
mana pun dianggap internet. Balasan dari koneksi yang diizinkan lewat lewat ct state.
Tabel lain (mis. blokir dari lingkaran perbaikan) tidak disentuh.
"""
import ipaddress
import sys

import yaml

PROTOS = {"tcp", "udp", "icmp", "any"}


def fail(msg):
    sys.exit(f"gen-rtr-fw: {msg}")


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("audit", "enforce"):
        fail("pakai: gen-rtr-fw.py <zones.yaml> <audit|enforce>")
    path, mode = sys.argv[1], sys.argv[2]
    with open(path) as f:
        cfg = yaml.safe_load(f)

    zones = cfg.get("zones") or {}
    public = cfg.get("default_public_zone", "internet")
    internal = {}
    for name, nets in zones.items():
        for n in nets:
            ipaddress.ip_network(n)  # gagal di sini kalau subnet salah tulis
        if name != public:
            internal[name] = nets
    if not internal:
        fail("tidak ada zona internal di zones.yaml")
    all_internal = sorted({n for nets in internal.values() for n in nets})

    def side(direction, zone):
        if zone == public:
            return f"ip {direction} != @internal"
        if zone not in internal:
            fail(f"zona '{zone}' di allowed_flows tidak ada di zones")
        return f"ip {direction} {{ {', '.join(internal[zone])} }}"

    rules = []
    for i, fl in enumerate(cfg.get("allowed_flows") or [], 1):
        try:
            src, dst, proto = fl["from"], fl["to"], fl["proto"]
        except KeyError as e:
            fail(f"allowed_flows ke-{i} tidak punya field {e}")
        ports = fl.get("ports") or []
        note = str(fl.get("note", "")).replace('"', "'")
        if proto not in PROTOS:
            fail(f"allowed_flows ke-{i}: proto '{proto}' tidak dikenal")
        if proto == "icmp" and ports:
            fail(f"allowed_flows ke-{i}: icmp tidak punya port")
        match = [side("saddr", src), side("daddr", dst)]
        plist = "{ " + ", ".join(str(int(p)) for p in ports) + " }"
        if proto in ("tcp", "udp"):
            match.append(f"{proto} dport {plist}" if ports else f"meta l4proto {proto}")
        elif proto == "icmp":
            match.append("meta l4proto icmp")
        elif ports:  # any + port
            match.append(f"meta l4proto {{ tcp, udp }} th dport {plist}")
        label = f"{src}->{dst} {proto} {','.join(map(str, ports)) or '*'}: {note}"
        rules.append(f'        {" ".join(match)} counter accept comment "{label[:120]}"')

    verdict = "drop" if mode == "enforce" else ""
    out = f"""# DIHASILKAN OTOMATIS oleh gen-rtr-fw.py dari {path} (mode {mode}). Jangan diedit manual.
table inet fw
delete table inet fw
table inet fw {{
    set internal {{
        type ipv4_addr
        flags interval
        elements = {{ {', '.join(all_internal)} }}
    }}

    chain forward {{
        type filter hook forward priority filter; policy accept;
        ct state established,related accept
{chr(10).join(rules)}
        meta nfproto ipv4 counter {verdict} comment "PELANGGARAN matriks zona (mode {mode})"
    }}
}}
"""
    sys.stdout.write(out)


if __name__ == "__main__":
    main()
