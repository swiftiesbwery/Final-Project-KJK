import json
from pathlib import Path

import pytest

from detect import runner
from detect.flood import FloodFilter
from detect.runner import Antrean, HealthSource, LokiWriter, lengkapi
from intel.feed import FeedSnapshot
from intel.lookup import ZoneDirectory
from tools.validate_alerts import check_alert, load_validator

SAMPEL = Path(__file__).resolve().parent.parent / "samples/health/pol07-sample.jsonl"
POL07 = json.loads(SAMPEL.read_text(encoding="utf-8").splitlines()[0])

ALERT = {
    "ts": "2026-12-16T10:00:00Z",
    "policy_id": "POL-02",
    "detector": "beaconing",
    "severity": "high",
    "src_ip": "192.168.10.50",
    "dst_ip": "203.0.113.80",
    "score": 80,
}


class FakeSession:
    def post(self, url, json, timeout):
        self.url, self.body = url, json
        return self

    def raise_for_status(self):
        pass


class WriterMati:
    def write(self, alerts):
        raise ConnectionError("Loki mati")


def test_stream_berlabel_source_engine():
    writer = LokiWriter("http://loki:3100/")
    writer.session = FakeSession()
    writer.write([ALERT])

    assert writer.session.url == "http://loki:3100/loki/api/v1/push"
    assert writer.session.body["streams"][0]["stream"]["source"] == "engine"


def test_antrean_bertahan_saat_gagal_kirim(tmp_path):
    path = tmp_path / "state" / "antrean.json"
    antrean = Antrean(path)
    antrean.tambah([ALERT])

    with pytest.raises(ConnectionError):
        antrean.kirim(WriterMati())

    assert Antrean(path).isi == [ALERT]


def test_cooldown_bertahan_setelah_restart(tmp_path):
    path = tmp_path / "state" / "cooldown.json"

    assert FloodFilter(300, 600, path).filter([ALERT]) == [ALERT]
    assert FloodFilter(300, 600, path).filter([ALERT]) == []


class FeedKosong:
    def load(self, now=None):
        return FeedSnapshot(indicators={}, stale=False, status_note=None)


def test_pol07_dari_loki_dibaca_dan_baris_rusak_dibuang():
    source = HealthSource("http://loki:3100")
    baris = [json.dumps(POL07), "bukan json", json.dumps({"ts": "x"})]
    source._query = lambda: [{"values": [["0", b] for b in baris]}]

    assert source.read() == [POL07]


def test_setiap_alert_punya_triage(monkeypatch):
    monkeypatch.setattr(runner, "FeedStore", FeedKosong)
    hasil = lengkapi([POL07], ZoneDirectory(), loki_url=None)

    assert check_alert(hasil[0], load_validator(), final=True) == []


def test_enrichment_gagal_tetap_ada_triage(monkeypatch):
    def rusak(*args, **kwargs):
        raise ValueError("rusak")

    monkeypatch.setattr(runner, "FeedStore", FeedKosong)
    monkeypatch.setattr(runner, "enrich_and_triage", rusak)

    assert lengkapi([POL07], ZoneDirectory())[0]["triage"]


def test_cooldown_pol07_dibedakan_per_komponen():
    lain = json.loads(json.dumps(POL07))
    lain["evidence"]["metrics"]["component"] = "zeek-sensor"
    flood = FloodFilter(300, 600)

    assert len(flood.filter([POL07, lain])) == 2
    assert flood.filter([POL07, lain]) == []
