"""remoteid.faa offline checks (no network)."""

import datetime as dt

import pytest

from remoteid import faa


def test_parse_serial_and_makes():
    s = faa.parse_serial("1581C5FKD12345678\0\0")
    assert (s.manufacturer_code, s.manufacturer_serial, s.makes) == ("1581", "5FKD12345678", ("DJI",))
    assert faa.makes("ZZZZ") == ()


@pytest.mark.parametrize("bad", ["1581", "1581C5FKD123", "15O1A1234567890", "1581G123456"])
def test_parse_serial_rejects(bad):
    with pytest.raises(ValueError):
        faa.parse_serial(bad)


SQUARE = {
    "features": [
        {
            "properties": {"notam_id": "6/0001", "type": "VIP", "floor_ft": 0, "floor_ref": "AGL",
                           "ceiling_ft": 18000, "ceiling_ref": "MSL",
                           "effective_utc": "2026-12-15T00:00:00Z", "expires_utc": "2026-12-15T06:00:00Z"},
            "geometry": {"type": "Polygon", "coordinates": [[[-80, 26], [-79, 26], [-79, 27], [-80, 27], [-80, 26]]]},
        }
    ]
}


def test_active_tfrs_time_place_altitude():
    t = dt.datetime(2026, 12, 15, 1, tzinfo=dt.timezone.utc)
    assert [p["notam_id"] for p in faa.active_tfrs(26.5, -79.5, when=t, geojson=SQUARE)] == ["6/0001"]
    assert faa.active_tfrs(26.5, -79.5, when=t - dt.timedelta(hours=2), geojson=SQUARE) == []
    assert faa.active_tfrs(28.0, -79.5, when=t, geojson=SQUARE) == []
    assert faa.active_tfrs(26.5, -79.5, when=t, msl_ft=20000, geojson=SQUARE) == []
