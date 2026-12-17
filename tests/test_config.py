import pytest
from datetime import datetime, timezone

from detect.config import (
    Config,
    parse_duration,
    parse_clock,
)


@pytest.fixture
def config():
    return Config()


# 1–4. Pengujian parse_duration
@pytest.mark.parametrize("teks, hasil", [
    ("30s", 30),
    ("10m", 600),
    ("2h", 7200),
    ("7d", 604800),
])
def test_parse_duration_valid(teks, hasil):
    assert parse_duration(teks) == hasil


# 5–6. Durasi tidak valid
@pytest.mark.parametrize("teks", ["10x", "abc"])
def test_parse_duration_invalid(teks):
    with pytest.raises(ValueError):
        parse_duration(teks)


# 7–8. Pengujian parse_clock
def test_parse_clock_valid():
    assert parse_clock("22:00").hour == 22
    assert parse_clock("22:00").minute == 0


def test_parse_clock_invalid():
    with pytest.raises(ValueError):
        parse_clock("25:00")


# 9–10. Pengujian parameter policy
def test_params_pol01(config):
    params = config.params("POL-01")
    assert params["window"] == "10m"
    assert params["baseline_period"] == "7d"


def test_params_pol02(config):
    params = config.params("POL-02")
    assert params["min_connections"] == 10


# 11–12. Pengujian konversi durasi policy
def test_seconds_pol01(config):
    assert config.seconds("POL-01", "window") == 600


def test_seconds_pol06(config):
    assert config.seconds("POL-06", "cache_max_age") == 21600


# 13–17. Pengujian pemetaan IP ke zona
def test_zone_of_office(config):
    assert config.zone_of("192.168.10.10") == "office"


def test_zone_of_dmz(config):
    assert config.zone_of("172.16.10.10") == "dmz"


def test_zone_of_data(config):
    assert config.zone_of("172.16.20.10") == "data"


def test_zone_of_internet(config):
    assert config.zone_of("203.0.113.10") == "internet"


def test_zone_of_unknown_private(config):
    assert config.zone_of("10.10.10.10") == "unknown"


# 18–19. Pengujian sensitivitas zona
def test_sensitivity_data(config):
    assert config.sensitivity("data") == 3


def test_sensitivity_unknown(config):
    assert config.sensitivity("unknown") == 1


# 20. Pengujian konversi waktu lokal
def test_local_time(config):
    waktu = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
    hasil = config.local_time(waktu)

    assert hasil.hour == 7
    assert hasil.day == 1


# 21–22. Pengujian jendela waktu malam
def test_is_night_inside_window(config):
    waktu = datetime(2026, 1, 1, 16, 0, tzinfo=timezone.utc)
    assert config.is_night(waktu) is True


def test_is_night_outside_window(config):
    waktu = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert config.is_night(waktu) is False


def test_longest_window_dari_policy():
    """Runner membaca log sepanjang jendela deteksi terpanjang (POL-02 15m), bukan 5m tetap (fase 4, T3)."""
    from detect.config import Config
    assert Config().longest_window() == 900
