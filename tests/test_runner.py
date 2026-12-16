import pytest

from detect.flood import FloodFilter
from detect.runner import Antrean, LokiWriter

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
