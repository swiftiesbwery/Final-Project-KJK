from datetime import datetime, timezone

from detect.config import Config
from detect.detectors.night_upload import NightUploadDetector


def record(ts, src, dst, size, uid="test"):
    return {
        "_log": "conn",
        "ts": ts,
        "id.orig_h": src,
        "id.resp_h": dst,
        "orig_bytes": size,
        "uid": uid,
        "orig_l2_addr": "aa:bb:cc:dd:ee:ff",
    }


def test_upload_abnormal_menghasilkan_alert():
    detector = NightUploadDetector(Config())

    # Dua window berbeda: historis dan window terbaru.
    records = [
        record(1797233200, "172.16.20.10", "203.0.113.66", 1_000_000),
        record(1797233803, "172.16.20.10", "203.0.113.66", 60_000_000),
    ]

    alerts = detector.process(
        records,
        datetime.now(timezone.utc),
    )

    assert len(alerts) == 1
    alert = alerts[0]

    assert alert["policy_id"] == "POL-01"
    assert alert["detector"] == "night_upload"
    assert alert["severity"] in ("medium", "high")
    assert alert["src_ip"] == "172.16.20.10"
    assert alert["evidence"]["metrics"]["bytes_out"] == 60_000_000
    assert alert["attack"] == ["T1048"]


def test_upload_di_bawah_minimum_tidak_alert():
    detector = NightUploadDetector(Config())

    records = [
        record(1797233200, "172.16.20.10", "203.0.113.66", 1_000),
        record(1797233803, "172.16.20.10", "203.0.113.66", 10_000_000),
    ]

    assert detector.process(
        records, datetime.now(timezone.utc)
    ) == []


def test_record_tanpa_orig_bytes_dilewati():
    detector = NightUploadDetector(Config())

    records = [{
        "_log": "conn",
        "ts": 1797233803,
        "id.orig_h": "172.16.20.10",
        "id.resp_h": "203.0.113.66",
    }]

    assert detector.process(
        records, datetime.now(timezone.utc)
    ) == []


def test_waktu_alert_dari_ts_zeek():
    detector = NightUploadDetector(Config())

    records = [
        record(1797233200, "172.16.20.10", "203.0.113.66", 1_000_000),
        record(1797233803, "172.16.20.10", "203.0.113.66", 60_000_000),
    ]

    alerts = detector.process(
        records,
        datetime(2030, 1, 1, tzinfo=timezone.utc),
    )

    assert len(alerts) == 1
    assert alerts[0]["ts"].startswith("2026-12-14T")
    assert alerts[0]["evidence"]["window_start"].endswith("Z")
    assert alerts[0]["evidence"]["window_end"].endswith("Z")


def test_baseline_dikumpulkan_lintas_polling_dan_disimpan(tmp_path):
    """Runner hanya memberi beberapa menit log per polling. Riwayat bucket harus terkumpul
    lintas panggilan (dan lintas restart lewat state file), supaya baseline tidak selalu nol."""
    now = datetime.now(timezone.utc)
    t0 = 1797200000 - (1797200000 % 600)
    state = tmp_path / "pol01.json"
    detector = NightUploadDetector(Config(), state_path=state)
    # 120 polling terpisah (12% dari 1008 window 7 hari): host rutin mengirim 40 MB per window 10 menit.
    # p95 dihitung atas SEMUA window 7 hari (window kosong = 0), jadi host harus aktif di > 5% window.
    for i in range(120):
        assert detector.process([record(t0 + i * 600 + 5, "172.16.20.10", "203.0.113.80",
                                        40_000_000, uid=f"u{i}")], now) == []
    # restart engine: riwayat dibaca dari file
    detector = NightUploadDetector(Config(), state_path=state)
    # 60 MB: di atas min 50 MB, tapi < 10 x p95 baseline (40 MB) -> bukan anomali untuk host ini
    assert detector.process([record(t0 + 120 * 600 + 5, "172.16.20.10", "203.0.113.80",
                                    60_000_000, uid="u120")], now) == []


def test_koneksi_sama_di_dua_polling_tidak_dihitung_dua_kali():
    now = datetime.now(timezone.utc)
    t0 = 1797200000 - (1797200000 % 600)
    detector = NightUploadDetector(Config())
    r = record(t0 + 5, "192.168.10.52", "203.0.113.66", 30_000_000, uid="sama")
    # lookback runner tumpang tindih: koneksi yang sama terbaca 3 kali -> tetap 30 MB, bukan 90 MB
    for _ in range(3):
        assert detector.process([r], now) == []


def test_byte_satu_window_dari_polling_berbeda_dijumlahkan():
    """Upload 2 x 30 MB di window 10 menit yang sama tapi terbaca di polling berbeda = 60 MB -> alert."""
    now = datetime.now(timezone.utc)
    t0 = 1797200000 - (1797200000 % 600)
    detector = NightUploadDetector(Config())
    assert detector.process([record(t0 + 5, "192.168.10.52", "203.0.113.66", 30_000_000, uid="a")], now) == []
    alerts = detector.process([record(t0 + 400, "192.168.10.52", "203.0.113.66", 30_000_000, uid="b")], now)
    assert len(alerts) == 1 and alerts[0]["evidence"]["metrics"]["bytes_out"] == 60_000_000


def test_tujuan_alert_tetap_tujuan_upload_besar_walau_polling_berikut_hanya_koneksi_kecil():
    now = datetime.now(timezone.utc)
    t0 = 1797200000 - (1797200000 % 600)
    detector = NightUploadDetector(Config())
    a1 = detector.process([record(t0 + 5, "192.168.10.52", "203.0.113.66", 80_000_000, uid="besar")], now)
    assert a1[0]["dst_ip"] == "203.0.113.66"
    # polling berikutnya, window yang sama: hanya koneksi kecil ke host lain
    a2 = detector.process([record(t0 + 200, "192.168.10.52", "203.0.113.80", 5_000, uid="kecil")], now)
    assert [a["dst_ip"] for a in a2] == ["203.0.113.66"]
