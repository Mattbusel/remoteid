"""Exercise the public API with the repository's labeled capture fixtures."""
from pathlib import Path

import pytest

import remoteid

DATA = Path(__file__).resolve().parents[2] / "tests" / "data"


@pytest.mark.parametrize("file, flagged, alerts", [
    ("spoof/cdc_wifi_random3.pcap", True, 3),
    ("odid_wifi_sample.pcap", False, 0),
])
def test_expected_alerts_and_inverted_label(file, flagged, alerts):
    data = (DATA / file).read_bytes()
    result = remoteid.check_capture(data, flagged=flagged)
    assert result["tracks"] > 0
    assert result["alerts"] == alerts
    assert result["passed"] is True
    assert remoteid.check_capture(data, flagged=not flagged)["passed"] is False


def test_bad_input_or_missing_label():
    with pytest.raises(ValueError):
        remoteid.check_capture(b"not a pcap", flagged=False)
    with pytest.raises(TypeError):
        remoteid.check_capture(b"")
