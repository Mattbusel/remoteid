"""Client for Tensorust UAS Pro, the hosted layer on top of this package.

This package decodes and grades what one receiver heard. UAS Pro
(https://uas.tensorust.com) takes what all your receivers heard and adds:
multi-receiver fusion, receiver-geometry spoofing and ID-cloning checks,
live FAA airspace and TFR alerts, a Part 89 broadcast check per aircraft,
flight history and replay, and CoT / KML / GeoJSON export. It also takes
MISB ST 0601 KLV video metadata: conformance reports, repair and
telemetry-to-map.

Plans and API keys: https://uas.tensorust.com/api/checkout?plan=pro&channel=pypi

    from remoteid.pro import ProClient
    pro = ProClient()                      # reads TUAS_KEY
    report = pro.analyze_capture(open("capture.pcap", "rb").read(),
                                 receiver="north", lat=38.90, lon=-77.20)
    for t in report["tracks"]:
        print(t["uas_id"], t["risk"], [a["code"] for a in t["anomalies"]])
    print(pro.airspace([{"lat": 38.8977, "lon": -77.0365, "height_m": 50}])["hits"])

Standard library only; nothing is sent anywhere unless you call it.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterable, Mapping, Optional

DEFAULT_BASE = "https://uas.tensorust.com"
PRICING_URL = "https://uas.tensorust.com/api/checkout?plan=pro&channel=pypi-remoteid&context=receiver-fusion"

__all__ = ["ProClient", "ProError", "DEFAULT_BASE", "PRICING_URL"]


class ProError(Exception):
    """An error answer from UAS Pro: 401 bad key, 403 lapsed subscription,
    413 over a per-request limit, 429 monthly quota."""

    def __init__(self, status: int, body: str):
        super().__init__(f"UAS Pro HTTP {status}: {body}")
        self.status = status
        self.body = body


class ProClient:
    """A UAS Pro API client. ``key`` defaults to the ``TUAS_KEY`` environment variable."""

    def __init__(self, key: Optional[str] = None, base: Optional[str] = None, timeout: float = 120.0):
        key = key or os.environ.get("TUAS_KEY")
        if not key:
            raise ProError(0, f"Set TUAS_KEY to fuse observations across receiver sites, cross-check receiver geometry and get unified tracks or TAK exports. UAS Pro ($149/month): {PRICING_URL}")
        self.key = key
        self.base = (base or os.environ.get("TUAS_BASE") or DEFAULT_BASE).rstrip("/")
        self.timeout = timeout

    def _post(self, path: str, body: bytes, content_type: str) -> tuple[bytes, Mapping[str, str]]:
        req = urllib.request.Request(
            self.base + path,
            data=body,
            method="POST",
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": content_type, "User-Agent": "remoteid-python pro"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            raise ProError(e.code, e.read().decode("utf-8", "replace")) from None

    def _get(self, path: str) -> Any:
        req = urllib.request.Request(self.base + path, headers={"Authorization": f"Bearer {self.key}", "User-Agent": "remoteid-python pro"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise ProError(e.code, e.read().decode("utf-8", "replace")) from None

    def analyze(self, records: Iterable[Mapping[str, Any]], receivers: Iterable[Mapping[str, Any]] = (), airspace: bool = True, *, save_history: bool = True, include_cot: bool = False) -> dict:
        """Fusion, spoofing / cloning analysis, airspace and Part 89 check of
        records from any number of receivers (one dict per received frame:
        t_ms, receiver, tx, transport, rssi, uas_id, lat, lon, alt_geo, ...)."""
        options = {"airspace": airspace, "history": save_history, "include": ["cot"] if include_cot else []}
        body = json.dumps({"records": list(records), "receivers": list(receivers), "options": options}).encode()
        return json.loads(self._post("/api/v1/rid/analyze", body, "application/json")[0])

    def analyze_capture(self, capture: bytes, receiver: str = "rx1", lat: Optional[float] = None, lon: Optional[float] = None, html: bool = False) -> Any:
        """Analyze a pcap / pcapng / RIDF capture. ``html=True`` returns the report page as text."""
        q = {"receiver": receiver}
        if lat is not None and lon is not None:
            q.update(lat=str(lat), lon=str(lon))
        if html:
            q["format"] = "html"
        out = self._post("/api/v1/rid/analyze?" + urllib.parse.urlencode(q), capture, "application/octet-stream")[0]
        return out.decode() if html else json.loads(out)

    def airspace(self, points: Iterable[Mapping[str, Any]]) -> dict:
        """Check points ({lat, lon, alt_m?, height_m?, t_ms?}) against live FAA
        airspace, restrictions, facility map ceilings and TFRs."""
        return json.loads(self._post("/api/v1/airspace/check", json.dumps({"points": list(points)}).encode(), "application/json")[0])

    def flights(self, **query: Any) -> dict:
        """Stored flights: uas_id, from, to (ms), min_risk."""
        return self._get("/api/v1/flights?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None}))

    def misb_report(self, data: bytes, fmt: str = "html") -> str:
        """MISB ST 0601 conformance (fmt: json, html, geojson, kml, csv) for a KLV stream or MPEG-TS file."""
        return self._post(f"/api/v1/misb/analyze?format={urllib.parse.quote(fmt)}", data, "application/octet-stream")[0].decode()

    def misb_repair(self, data: bytes, insert_version: Optional[int] = None, drop_time_regressions: bool = False) -> tuple[bytes, dict]:
        """Repaired ST 0601 KLV bytes and the repair summary."""
        q = {}
        if insert_version:
            q["insert_version"] = str(insert_version)
        if drop_time_regressions:
            q["drop_time_regressions"] = "true"
        body, headers = self._post("/api/v1/misb/repair?" + urllib.parse.urlencode(q), data, "application/octet-stream")
        summary = next((v for k, v in headers.items() if k.lower() == "x-repair-summary"), "{}")
        return body, json.loads(summary)

    def me(self) -> dict:
        """Plan, status and this month's usage."""
        return self._get("/api/v1/me")
