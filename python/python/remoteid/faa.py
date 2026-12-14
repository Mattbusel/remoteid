"""FAA data for Remote ID receivers: serial numbers and TFRs. Standard library only.

* ``parse_serial(s)``: check an ANSI/CTA-2063-A serial (the Basic ID serial) and name the
  makes behind its manufacturer code, from a bundled table built from the FAA Remote ID
  Declarations of Compliance. No network.
* ``DocDb``: every FAA-declared Remote ID serial and serial range, so a serial resolves to
  make, model and declaration status with one local lookup. Downloads the daily build of
  https://github.com/Mattbusel/faa-remote-id-serials once and caches it.
* ``active_tfrs(lat, lon)``: FAA Temporary Flight Restrictions at a point, now, from the hourly
  https://github.com/Mattbusel/faa-tfr-geojson feed.

    from remoteid import faa
    faa.parse_serial("1581C5FKD12345678").makes      # ('DJI',)
    db = faa.DocDb()                                 # ~90 MB download, cached
    db.lookup("1581C5FKD12345678")                   # [{'make': ..., 'model': ..., 'status': ...}]
    faa.active_tfrs(38.8977, -77.0365, agl_ft=200)   # [{'notam_id': ..., 'type': ...}, ...]

Not for navigation. Live checks of every receiver's tracks against FAA airspace and TFRs,
spoofing detection and alerts: ``remoteid.pro`` and Tensorust UAS Pro
(https://uas.tensorust.com/?channel=remoteid-faa-py&utm_source=remoteid-faa-py).
"""

from __future__ import annotations

import datetime as _dt
import gzip
import json
import os
import re
import sqlite3
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from ._mfr_codes import CODES, TABLE_BUILT

__all__ = ["Serial", "parse_serial", "makes", "DocDb", "active_tfrs", "TABLE_BUILT"]

DOC_DB_URL = "https://github.com/Mattbusel/faa-remote-id-serials/releases/latest/download/remote-id.sqlite.gz"
TFR_URL = "https://github.com/Mattbusel/faa-tfr-geojson/releases/latest/download/tfr.geojson"
_UA = {"User-Agent": "remoteid-python (faa)"}
_SERIAL = re.compile(r"^[0-9A-HJ-NP-Z]{4}[1-9A-F][0-9A-HJ-NP-Z]{1,15}$")


@dataclass(frozen=True)
class Serial:
    """A well-formed ANSI/CTA-2063-A serial number."""

    serial: str
    manufacturer_code: str
    manufacturer_serial: str
    makes: tuple[str, ...]


def makes(code: str) -> tuple[str, ...]:
    """Makes whose FAA Remote ID declarations use this 4-character manufacturer code."""
    return CODES.get(code, ())


def parse_serial(s: str) -> Serial:
    """Checks a serial; raises ``ValueError`` saying which rule it breaks.

    NUL padding and spaces around it (as in the 20-byte Basic ID field) are ignored.
    """
    s = s.strip("\0 ")
    if not 6 <= len(s) <= 20:
        raise ValueError("a CTA-2063-A serial has 6 to 20 characters")
    if not _SERIAL.match(s):
        raise ValueError("not a CTA-2063-A serial: 4-char code, length char 1-9/A-F, then 0-9/A-Z without O and I")
    declared = int(s[4], 16)
    if declared != len(s) - 5:
        raise ValueError(f"the length code says {declared} characters follow, but {len(s) - 5} do")
    return Serial(s, s[:4], s[5:], makes(s[:4]))


def _cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or (os.environ.get("LOCALAPPDATA") if os.name == "nt" else None)
    return Path(base or Path.home() / ".cache") / "remoteid"


class DocDb:
    """FAA Remote ID declarations with their serials and ranges, as a local SQLite file.

    Downloads the latest daily build to ``path`` (default: the user cache directory) when the
    file is missing or older than ``max_age_days``.
    """

    def __init__(self, path: str | os.PathLike | None = None, *, max_age_days: float = 7, url: str = DOC_DB_URL):
        self.path = Path(path) if path else _cache_dir() / "remote-id.sqlite"
        if not self.path.exists() or time.time() - self.path.stat().st_mtime > max_age_days * 86400:
            self.refresh(url)
        self._db = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)

    def refresh(self, url: str = DOC_DB_URL) -> None:
        """Downloads the latest build now."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".part")
        with urllib.request.urlopen(urllib.request.Request(url, headers=_UA), timeout=300) as r, \
                gzip.GzipFile(fileobj=r) as g, open(tmp, "wb") as f:
            while chunk := g.read(1 << 20):
                f.write(chunk)
        os.replace(tmp, self.path)

    def lookup(self, serial: str) -> list[dict]:
        """Declarations covering this serial (exact or by range): make, model, status, kind."""
        s = serial.strip("\0 ")
        rows = self._db.execute(
            """SELECT d.tracking_number, d.make, d.model, d.series, d.status, d.kind FROM docs d
                 JOIN serials x USING (tracking_number) WHERE x.serial = ?
               UNION
               SELECT d.tracking_number, d.make, d.model, d.series, d.status, d.kind FROM docs d
                 JOIN serial_ranges r USING (tracking_number)
                 WHERE ? BETWEEN r.first AND r.last AND length(r.first) = length(?)""",
            (s, s, s),
        ).fetchall()
        keys = ("tracking_number", "make", "model", "series", "status", "kind")
        return [dict(zip(keys, r)) for r in rows]

    def close(self) -> None:
        self._db.close()


def _in_ring(ring, x: float, y: float) -> bool:
    inside, j = False, len(ring) - 1
    for i in range(len(ring)):
        xi, yi = ring[i][0], ring[i][1]
        xj, yj = ring[j][0], ring[j][1]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


def _ts(s):
    return _dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def active_tfrs(lat: float, lon: float, *, agl_ft: float | None = None, msl_ft: float | None = None,
                when: _dt.datetime | None = None, geojson: dict | None = None) -> list[dict]:
    """TFR areas containing the point, in effect at ``when`` (default now, UTC).

    Altitudes are compared only in the area's own reference (AGL or MSL); anything not
    comparable counts as inside. Pass ``geojson`` to reuse a feed you already downloaded.
    """
    if geojson is None:
        with urllib.request.urlopen(urllib.request.Request(TFR_URL, headers=_UA), timeout=60) as r:
            geojson = json.load(r)
    now = when or _dt.datetime.now(_dt.timezone.utc)
    out = []
    for f in geojson.get("features", []):
        p, g = f.get("properties", {}), f.get("geometry") or {}
        eff, exp = _ts(p.get("effective_utc")), _ts(p.get("expires_utc"))
        if (eff and now < eff) or (exp and now >= exp):
            continue
        alt = {"AGL": agl_ft, "MSL": msl_ft, "FL": msl_ft}
        c, fl = alt.get(p.get("ceiling_ref")), alt.get(p.get("floor_ref"))
        if p.get("ceiling_ft") is not None and c is not None and c > p["ceiling_ft"]:
            continue
        if p.get("floor_ft") is not None and fl is not None and fl < p["floor_ft"]:
            continue
        polys = [g["coordinates"]] if g.get("type") == "Polygon" else g.get("coordinates", [])
        if any(rings and _in_ring(rings[0], lon, lat) and not any(_in_ring(h, lon, lat) for h in rings[1:]) for rings in polys):
            out.append(p)
    return out
