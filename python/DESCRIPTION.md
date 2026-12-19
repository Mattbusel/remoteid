# remoteid

## Check Remote ID alerts in pytest

Use recorded PCAP files to catch false alarms and missed alerts before shipping a receiver update. Install with `python -m pip install remoteid`. The check runs locally and returns counts without exposing device identifiers.

```python
from pathlib import Path
import remoteid

def test_receiver_captures():
    for file, flagged in [("spoof.pcap", True), ("control.pcap", False)]:
        result = remoteid.check_capture(Path(file).read_bytes(), flagged=flagged)
        assert result["passed"], (file, result)
```

[Get the flagged capture](https://github.com/Mattbusel/remoteid/raw/53ab7f3f070f2c6efc57548188143d045c236133/tests/data/spoof/cdc_wifi_random3.pcap) and [clean control](https://github.com/Mattbusel/remoteid/raw/53ab7f3f070f2c6efc57548188143d045c236133/tests/data/odid_wifi_sample.pcap). Save them as `spoof.pcap` and `control.pcap`. Expect three alerts in the first and zero in the second. The detector labels suspicious or spoofed tracks as alerts. Every track must match the label. No tracks means failure. A clean run cannot establish identity.

[Run in GitHub Actions](https://github.com/marketplace/actions/remote-id-spoof-replay) · [Compare multiple receivers with UAS Pro](https://uas.tensorust.com/?channel=remoteid-pypi&utm_campaign=pytest#pricing) · [Subscribe](https://uas.tensorust.com/api/checkout?plan=pro&channel=pypi-remoteid)

## Decode live frames

Drone Remote ID for Python, backed by the Rust crate
[`remoteid`](https://crates.io/crates/remoteid). It decodes ASTM F3411-22a /
ASD-STAN EN 4709-002 broadcasts (Bluetooth 4 and 5, Wi-Fi Beacon and NAN),
and it judges them: every transmitter gets a verdict of `authenticated`,
`plausible`, `suspicious` or `spoofed`, with the reasons.

```python
import remoteid

# One frame: a whole 802.11 frame, radiotap, a scapy Dot11Elt.info,
# Bluetooth advertising data, or a raw message pack.
frame = remoteid.decode(elt.info, "wifi_vendor_ie")
for m in frame["messages"]:
    if m["type"] == "location":
        print(m["latitude"], m["longitude"], m["altitude_geo"])

# Many frames: a verdict per transmitter.
tracker = remoteid.Tracker()
v = tracker.ingest(adv_data, "ble_adv", address="c4:5e:12:34:56:78", rssi=-71)
if v.is_alert:
    print(v.verdict, v.reasons, v.spoofer)   # e.g. spoofed ['teleport', 'tsf_wall_clock'] None

# tar1090 / readsb aircraft.json (operator position left out by default)
open("aircraft.json", "w").write(tracker.aircraft_json())
```

What the verdict looks at: kinematic plausibility (jumps, impossible
speed, reported speed / course / climb against the track flown), timestamp
and counter continuity, Wi-Fi TSF behaviour, agreement between transports
and transmitters claiming one identity, fingerprints of two public spoofing
tools, and DRIP (RFC 9575) Ed25519 signatures. Pass registry or pinned keys
as `Tracker(trusted_keys={det: public_key})`.

Wheels are abi3 (CPython 3.10 and later) for Linux, macOS and Windows.
Full documentation: <https://github.com/Mattbusel/remoteid/blob/main/docs/python.md>.
