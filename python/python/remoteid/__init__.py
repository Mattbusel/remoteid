"""Drone Remote ID decoding and trust verdicts.

Python bindings for the Rust crate `remoteid`:

* ``decode(data, transport="auto")``: one Remote ID frame to message dicts
  (ASTM F3411-22a / ASD-STAN EN 4709-002, Bluetooth 4/5, Wi-Fi Beacon/NAN).
* ``Tracker()``: keeps every transmitter and grades it ``authenticated``,
  ``plausible``, ``suspicious`` or ``spoofed``, with the reasons (kinematic
  plausibility, timestamp and counter continuity, Wi-Fi TSF behaviour,
  agreement across transports, known spoofer fingerprints, DRIP RFC 9575
  Ed25519 signatures).
* ``Tracker.aircraft_json()``: readsb ``aircraft.json`` for tar1090.
* ``read_ridf`` / ``write_ridf``: RIDF v0 receiver records.

FAA data with no extra install: ``remoteid.faa`` checks CTA-2063-A serials and
names their makers, resolves a serial to make and model from every FAA Remote ID
declaration, and lists the TFRs at a point.

Several receivers, FAA airspace and TFR alerts, Part 89 reports, flight
history and TAK export: ``remoteid.pro`` is the client for Tensorust UAS Pro
(https://uas.tensorust.com/#pricing).
"""

from ._remoteid import Tracker, Verdict, __version__, check_capture, decode, read_ridf, write_ridf

TRANSPORTS = (
    "auto",
    "payload",
    "wifi_frame",
    "radiotap",
    "wifi_vendor_ie",
    "wifi_ies",
    "nan",
    "ble_adv",
    "ble_service_data",
)

__all__ = ["Tracker", "Verdict", "check_capture", "decode", "read_ridf", "write_ridf", "TRANSPORTS", "__version__"]
