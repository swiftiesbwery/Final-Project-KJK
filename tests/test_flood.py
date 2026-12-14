from datetime import datetime, timedelta, timezone

from detect.flood import FloodFilter

T0 = datetime(2026, 12, 14, 10, 0, 0, tzinfo=timezone.utc)
MENIT = 60


def alert(detik, score=50, src="192.168.10.50", dst="203.0.113.66", policy="POL-02"):
    ts = (T0 + timedelta(seconds=detik)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"policy_id": policy, "src_ip": src, "dst_ip": dst, "score": score, "ts": ts,
            "evidence": {"metrics": {"koneksi": 12}}}


def filt(**kw):
    return FloodFilter(aggregate_window=5 * MENIT, cooldown=10 * MENIT, **kw)


def test_100_alert_sejenis_jadi_satu():
    f = filt()
    masuk = [alert(i, score=i % 90) for i in range(100)]
    keluar = f.filter(masuk)
    assert len(keluar) == 1
    assert keluar[0]["score"] == 89
    assert keluar[0]["evidence"]["metrics"]["merged_count"] == 100


def test_satu_alert_tidak_diberi_merged_count():
    keluar = filt().filter([alert(0)])
    assert "merged_count" not in keluar[0]["evidence"]["metrics"]


def test_alert_asli_tidak_diubah():
    a1, a2 = alert(0), alert(1)
    filt().filter([a1, a2])
    assert "merged_count" not in a1["evidence"]["metrics"]
    assert "merged_count" not in a2["evidence"]["metrics"]


def test_kunci_berbeda_tidak_digabung():
    keluar = filt().filter([alert(0, dst="203.0.113.66"), alert(0, dst="203.0.113.99"),
                            alert(0, policy="POL-01")])
    assert len(keluar) == 3


def test_cooldown_di_antar_evaluasi():
    f = filt()
    assert len(f.filter([alert(0)])) == 1
    assert f.filter([alert(5 * MENIT)]) == []
    assert f.ditekan == 1
    assert len(f.filter([alert(10 * MENIT)])) == 1


def test_cooldown_untuk_jendela_berbeda_dalam_satu_panggilan():
    keluar = filt().filter([alert(0), alert(6 * MENIT)])
    assert len(keluar) == 1


def test_restart_tidak_mengulang_alert(tmp_path):
    state = tmp_path / "state.json"
    assert len(filt(state_path=state).filter([alert(0)])) == 1
    f_baru = filt(state_path=state)
    assert f_baru.filter([alert(30)]) == []


def test_tanpa_state_path_jalan_di_memori():
    f = filt()
    assert len(f.filter([alert(0)])) == 1
    assert f.filter([]) == []
