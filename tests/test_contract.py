"""Tes kontrak: alert tiruan harus lolos skema, dan pelanggaran kontrak harus tertangkap."""

import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from detect.detectors.base import new_alert, utc_iso  # noqa: E402
from validate_alerts import check_alert, load_validator  # noqa: E402

V = load_validator()


def load(name):
    return [json.loads(l) for l in (ROOT / "samples" / name).read_text().splitlines() if l.strip()]


@pytest.mark.parametrize("alert", load("alerts-mock.jsonl"), ids=lambda a: a["policy_id"])
def test_mock_mentah_lolos_format(alert):
    assert check_alert(alert, V, final=False) == []


@pytest.mark.parametrize("alert", load("alerts-mock.jsonl"), ids=lambda a: a["policy_id"])
def test_mock_mentah_ditolak_mode_final(alert):
    assert any("triage" in e for e in check_alert(alert, V, final=True))


@pytest.mark.parametrize("alert", load("alerts-mock-final.jsonl"), ids=lambda a: a["policy_id"])
def test_mock_final_lolos_mode_final(alert):
    assert check_alert(alert, V, final=True) == []


def base_alert():
    return copy.deepcopy(load("alerts-mock.jsonl")[0])


@pytest.mark.parametrize(
    "mutate, kata",
    [
        (lambda a: a.update(src_ip="999.1.1.1"), "src_ip"),
        (lambda a: a.update(src_zone="kantor"), "src_zone"),
        (lambda a: a.update(severity="urgent"), "severity"),
        (lambda a: a.update(score=150), "score"),
        (lambda a: a.update(ts="2026-12-15 19:10:00"), "ts"),          # bukan ISO UTC dengan Z
        (lambda a: a.update(policy_id="POL-1"), "policy_id"),
        (lambda a: a.update(field_baru=1), "field_baru"),               # field di luar kontrak
        (lambda a: a["attack"].append("T48"), "attack"),
        (lambda a: a.pop("triage"), "triage"),                           # field wajib hilang
        (lambda a: a["evidence"].update(window_start="2026-12-16T00:00:00Z"), "window_start"),
    ],
)
def test_pelanggaran_kontrak_tertangkap(mutate, kata):
    a = base_alert()
    mutate(a)
    errs = check_alert(a, V, final=False)
    assert errs, "harusnya gagal"
    assert any(kata in e for e in errs), errs


class _D:
    name = "contoh"
    policy_id = "POL-02"


def test_new_alert_menolak_datetime_tanpa_zona():
    with pytest.raises(ValueError):
        utc_iso(datetime(2026, 12, 15, 10, 0, 0))


def test_new_alert_menolak_zona_salah():
    t = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError):
        new_alert(detector=_D(), ts=t, severity="low", score=1, summary="cukup panjang di sini",
                  src_ip=None, dst_ip=None, src_zone="kantor", dst_zone="dmz",
                  window_start=t, window_end=t)


def test_new_alert_hasilnya_lolos_skema():
    t = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
    a = new_alert(detector=_D(), ts=t, severity="low", score=1, summary="cukup panjang di sini",
                  src_ip="192.168.10.50", dst_ip="203.0.113.66", src_zone="office", dst_zone="internet",
                  window_start=t, window_end=t)
    assert check_alert(a, V, final=False) == []
