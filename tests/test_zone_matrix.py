import json
from datetime import datetime, timezone

import jsonschema
import pytest

from detect.config import ROOT, Config
from detect.detectors.zone_matrix import ZoneMatrixDetector

SKEMA = json.loads((ROOT / "schema" / "alert.schema.json").read_text(encoding="utf-8"))
NOW = datetime.now(timezone.utc)


def conn(src, dst, port, proto="tcp", state="SF", ts=1797233800.0, uid="C1", orig_bytes=100):
    return {"_log": "conn", "ts": ts, "uid": uid, "id.orig_h": src, "id.resp_h": dst,
            "id.resp_p": port, "proto": proto, "conn_state": state, "orig_bytes": orig_bytes}


@pytest.fixture
def det():
    return ZoneMatrixDetector(Config())


@pytest.mark.parametrize("rec", [
    conn("192.168.10.50", "172.16.10.10", 443),                 # office -> web DMZ
    conn("192.168.10.50", "172.16.10.53", 53, "udp"),           # office -> resolver
    conn("192.168.10.50", "203.0.113.80", 443),                 # office -> internet web
    conn("192.168.10.50", "203.0.113.80", 8, "icmp"),           # ping (port = tipe ICMP, diabaikan)
    conn("172.16.10.10", "172.16.20.10", 5432),                 # web -> DB
    conn("172.16.10.53", "203.0.113.66", 53, "udp"),            # resolver -> DNS luar
    conn("172.16.20.10", "203.0.113.80", 443),                  # backup
    conn("203.0.113.66", "172.16.10.10", 443),                  # internet -> web DMZ (port-forward)
    conn("192.168.10.50", "192.168.10.51", 445),                # di dalam satu zona: tidak dinilai
    conn("192.168.10.50", "224.0.0.251", 5353, "udp"),          # multicast
    conn("fe80::1", "fe80::2", 546, "udp"),                     # IPv6
])
def test_alur_yang_diizinkan_atau_bukan_alur_tidak_alert(det, rec):
    assert det.process([rec], NOW) == []


def test_pelanggaran_tersambung_alert_tinggi_dan_sesuai_skema(det):
    alerts = det.process([conn("192.168.10.50", "172.16.20.10", 5432, uid=f"C{i}", ts=1797233800 + i)
                          for i in range(3)], NOW)
    assert len(alerts) == 1
    a = alerts[0]
    jsonschema.validate(a, SKEMA)
    assert a["policy_id"] == "POL-05" and a["severity"] == "high"
    assert (a["src_zone"], a["dst_zone"]) == ("office", "data")
    m = a["evidence"]["metrics"]
    assert m["connections"] == 3 and m["established"] == 3 and m["blocked"] == 0 and m["dst_port"] == 5432


def test_percobaan_yang_diblok_tetap_dilaporkan_dengan_skor_lebih_rendah(det):
    lolos = det.process([conn("172.16.10.10", "192.168.10.50", 22, state="SF")], NOW)[0]
    diblok = det.process([conn("172.16.10.10", "192.168.10.50", 22, state="S0", orig_bytes=0)], NOW)[0]
    assert diblok["severity"] == "medium" and diblok["evidence"]["metrics"]["blocked"] == 1
    assert diblok["score"] < lolos["score"]


def test_dns_langsung_ke_internet_dari_office_melanggar(det):
    a = det.process([conn("192.168.10.50", "203.0.113.80", 53, "udp")], NOW)
    assert len(a) == 1 and a[0]["dst_zone"] == "internet"


def test_count_blocked_attempts_false_mengabaikan_yang_diblok():
    cfg = Config()
    cfg.policy["policies"]["POL-05"]["params"]["count_blocked_attempts"] = False
    det = ZoneMatrixDetector(cfg)
    assert det.process([conn("172.16.10.10", "192.168.10.50", 22, state="S0")], NOW) == []
    assert len(det.process([conn("172.16.10.10", "192.168.10.50", 22, state="SF")], NOW)) == 1


def test_matriks_sama_dengan_yang_dipakai_firewall(det):
    # setiap baris allowed_flows harus dianggap "boleh" oleh detektor
    for fl in Config().zones["allowed_flows"]:
        port = (fl["ports"] or [1])[0]
        proto = "tcp" if fl["proto"] == "any" else fl["proto"]
        assert det.diizinkan(fl["from"], fl["to"], proto, port), fl
