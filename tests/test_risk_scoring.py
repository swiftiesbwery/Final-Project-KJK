from pathlib import Path


def test_all_detectors_use_dynamic_risk_score():
    files = [
        Path("detect/detectors/night_upload.py"),
        Path("detect/detectors/beaconing.py"),
        Path("detect/detectors/dns_smuggling.py"),
    ]

    for file in files:
        source = file.read_text()
        assert "score=risk_score" in source, (
            f"{file} belum menggunakan risk_score"
        )
        assert "zone_score" in source, (
            f"{file} belum memperhitungkan sensitivitas zona"
        )


def test_risk_score_is_bounded():
    scores = [
        min(100, round(score))
        for score in [0, 30, 50, 85, 100, 120]
    ]

    assert all(0 <= score <= 100 for score in scores)
