from datetime import datetime, timezone
from zoneinfo import ZoneInfo
import unittest

from replay.replay_pcap import compute_shift

WIB = ZoneInfo("Asia/Jakarta")


class TestReplayShift(unittest.TestCase):
    def test_explicit_shift(self):
        self.assertEqual(compute_shift(1000.0, 1060.0, "02:00", -3600.0), -3600.0)

    def test_siang_geser_ke_02_wib_hari_yang_sama(self):
        now = datetime(2026, 12, 15, 7, 0, tzinfo=timezone.utc)  # 14:00 WIB
        first = now.timestamp() - 120
        shift = compute_shift(first, first + 60, "02:00", None, now_utc=now)
        shifted = datetime.fromtimestamp(first + shift, tz=WIB)
        self.assertEqual((shifted.year, shifted.month, shifted.day, shifted.hour, shifted.minute), (2026, 12, 15, 2, 0))

    def test_pcap_panjang_tidak_melewati_waktu_sekarang(self):
        now = datetime(2026, 12, 15, 3, 15, tzinfo=timezone.utc)  # 10:15 WIB
        first = now.timestamp() - 50000
        last = first + 14 * 3600  # durasi 14 jam
        shift = compute_shift(first, last, "02:00", None, now_utc=now)
        self.assertLessEqual(last + shift, now.timestamp() - 60)
        shifted = datetime.fromtimestamp(first + shift, tz=WIB)
        self.assertEqual((shifted.day, shifted.hour), (14, 2))


if __name__ == "__main__":
    unittest.main()

