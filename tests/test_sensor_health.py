from datetime import datetime, timezone
from pathlib import Path
import json
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sensor" / "health"))
import sensor_health as sh


class TestSensorHealth(unittest.TestCase):
    def test_load_policy_yaml_repo(self):
        policy = Path(__file__).resolve().parent.parent / "policy" / "policy.yaml"
        cfg = sh.load_pol07_config(policy)
        self.assertEqual(cfg["max_log_gap"], "5m")
        self.assertEqual(cfg["max_capture_loss_pct"], 1.0)
        self.assertEqual(cfg["max_disk_used_pct"], 80.0)
        self.assertEqual(cfg["severity"], "critical")

    def test_parse_duration(self):
        self.assertEqual(sh.parse_duration_s("30s"), 30)
        self.assertEqual(sh.parse_duration_s("5m"), 300)
        self.assertEqual(sh.parse_duration_s("2h"), 7200)

    def test_zeek_capture_loss_alert(self):
        now = datetime(2026, 12, 15, 4, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "capture_loss.log"
            p.write_text(json.dumps({"ts": now.timestamp() - 10, "percent_lost": 2.5, "gaps": 5, "acks": 200}))
            ok, m = sh.check_zeek_capture_loss(p, 1.0, now)
            self.assertFalse(ok)
            self.assertEqual(m["reason"], "capture_loss")

    def test_suricata_drop_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "eve.json"
            rec = {"event_type": "stats", "stats": {"capture": {"kernel_packets_delta": 1000, "kernel_drops_delta": 25}}}
            p.write_text(json.dumps(rec))
            ok, m = sh.check_suricata_drops(p, 1.0)
            self.assertFalse(ok)
            self.assertEqual(m["drop_pct"], 2.5)

    def test_make_pol07_alert_shape(self):
        now = datetime(2026, 12, 15, 4, 0, tzinfo=timezone.utc)
        a = sh.make_pol07_alert(now=now, window_s=60, severity="critical", summary="Sensor suricata mati saat uji", metrics={"component": "suricata-sensor"})
        self.assertEqual(a["policy_id"], "POL-07")
        self.assertIsNone(a["src_ip"])
        self.assertEqual(a["src_zone"], "unknown")
        self.assertIsNone(a["triage"])


if __name__ == "__main__":
    unittest.main()

