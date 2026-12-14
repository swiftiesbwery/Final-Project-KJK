import json
from datetime import datetime, timezone

import jsonschema
import pytest

from detect.config import ROOT, Config
from detect.detectors.new_device import NewDeviceDetector

SKEMA = json.loads((ROOT / "schema" / "alert.schema.json").read_text(encoding="utf-8"))
NOW = datetime.now(timezone.utc)


def conn(mac, ip="192.168.10.100", ts=1797233800.0, dst="172.16.10.53", uid="C1"):
    return {"_log": "conn", "ts": ts, "uid": uid, "id.orig_h": ip, "id.resp_h": dst,
            "id.resp_p": 53, "proto": "udp", "orig_l2_addr": mac, "resp_l2_addr": "02:00:00:0a:00:01"}


@pytest.fixture
def det(tmp_path):
    return NewDeviceDetector(Config(), state_path=tmp_path / "pol04.json")


def test_perangkat_lab_yang_dikenal_tidak_alert(det):
    records = [conn("02:00:00:0a:00:50", "192.168.10.50"), conn("02:00:00:da:00:10", "172.16.20.10")]
    assert det.process(records, NOW) == []


def test_perangkat_baru_alert_sekali_dan_sesuai_skema(det):
    mac = "02:de:ad:be:ef:01"
    records = [conn(mac, ts=1797233800 + i, uid=f"C{i}") for i in range(3)]
    alerts = det.process(records, NOW)
    assert len(alerts) == 1
    a = alerts[0]
    jsonschema.validate(a, SKEMA)
    assert a["policy_id"] == "POL-04" and a["detector"] == "new_device"
    assert a["src_ip"] == "192.168.10.100" and a["src_zone"] == "office"
    assert a["evidence"]["src_mac"] == mac
    assert a["evidence"]["metrics"]["connections"] == 3
    assert a["evidence"]["zeek_uids"] == ["C0", "C1", "C2"]
    # batch berikutnya: perangkat yang sama tidak dilaporkan lagi
    assert det.process([conn(mac, ts=1797233900)], NOW) == []


def test_state_bertahan_setelah_engine_restart(tmp_path):
    state = tmp_path / "pol04.json"
    mac = "02:de:ad:be:ef:02"
    assert len(NewDeviceDetector(Config(), state_path=state).process([conn(mac)], NOW)) == 1
    assert NewDeviceDetector(Config(), state_path=state).process([conn(mac, ts=1797234000)], NOW) == []


def test_perangkat_dikenal_pindah_zona_dianggap_baru(det):
    # MAC PC kantor muncul dengan IP DMZ
    alerts = det.process([conn("02:00:00:0a:00:50", "172.16.10.120")], NOW)
    assert len(alerts) == 1 and alerts[0]["src_zone"] == "dmz"


def test_internet_ipv6_dan_mac_rusak_diabaikan(det):
    records = [
        conn("02:00:00:ed:00:02", "203.0.113.66"),       # dari internet: MAC router edge
        conn("02:aa:bb:cc:dd:ee", "fe80::1"),            # IPv6 link-local
        conn("bukan-mac", "192.168.10.101"),
        conn(None, "192.168.10.102"),
        {"_log": "dns", "ts": 1797233800, "id.orig_h": "192.168.10.103", "orig_l2_addr": "02:11:11:11:11:11"},
    ]
    assert det.process(records, NOW) == []


def test_mac_huruf_besar_dianggap_sama(det):
    assert det.process([conn("02:00:00:0A:00:50", "192.168.10.50")], NOW) == []


def test_skor_lebih_tinggi_di_zona_data(det):
    office = det.process([conn("02:01:01:01:01:01", "192.168.10.110")], NOW)[0]
    data = det.process([conn("02:02:02:02:02:02", "172.16.20.110")], NOW)[0]
    assert data["score"] > office["score"]


def test_file_devices_dengan_mac_salah_ditolak(tmp_path):
    rusak = tmp_path / "devices.yaml"
    rusak.write_text('devices:\n  - {mac: "zz:00", zone: office}\n', encoding="utf-8")
    with pytest.raises(ValueError):
        NewDeviceDetector(Config(), devices_path=rusak)
