import gzip
import json

from detect.sources import FileSource, log_type

SAMPLE = "samples/zeek/spike/conn.log"


def test_log_type():
    assert log_type("conn.log") == "conn"
    assert log_type("/var/log/zeek/current/dns.log") == "dns"
    assert log_type("conn.2026-12-14.sisa-1.log.gz") == "conn"


def test_baca_sampel_asli():
    src = FileSource(SAMPLE)
    recs = src.read()
    assert len(recs) > 0
    assert all(r["_log"] == "conn" and isinstance(r["ts"], float) for r in recs)
    assert [r["ts"] for r in recs] == sorted(r["ts"] for r in recs)
    assert src.rusak == 0


def test_baris_rusak_dilewati_dan_dihitung(tmp_path):
    f = tmp_path / "conn.log"
    f.write_text('{"ts":2.0,"uid":"a"}\n\nbukan json\n{"uid":"tanpa-ts"}\n[1,2]\n{"ts":1.0,"uid":"b"}\n')
    src = FileSource(f)
    recs = src.read()
    assert [r["uid"] for r in recs] == ["b", "a"]
    assert src.rusak == 3


def test_baca_gz_dan_folder_rotasi(tmp_path):
    (tmp_path / "conn.log").write_text('{"ts":3.0,"uid":"c"}\n')
    (tmp_path / "conn.2026-12-14.sisa-1.log").write_text('{"ts":1.0,"uid":"a"}\n')
    with gzip.open(tmp_path / "dns.2026-12-13.log.gz", "wt") as f:
        f.write(json.dumps({"ts": 2.0, "uid": "b", "query": "x.com"}) + "\n")
    recs = FileSource(tmp_path).read()
    assert [(r["uid"], r["_log"]) for r in recs] == [("a", "conn"), ("b", "dns"), ("c", "conn")]
