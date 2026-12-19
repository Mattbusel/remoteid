//! Client for **Tensorust UAS Pro**, the hosted layer on top of this crate
//! (feature `pro`).
//!
//! This crate decodes and grades what *one* receiver heard. UAS Pro
//! (<https://uas.tensorust.com>) takes what *all* your receivers heard and
//! adds what a single receiver cannot know:
//!
//! * **multi-receiver fusion**: one track per aircraft across every
//!   receiver, with each receiver's RSSI on each point;
//! * **receiver-geometry spoofing checks**: positions no receiver could have
//!   heard, RSSI that contradicts where the drone claims to be, one UAS ID
//!   broadcast from two places or two transmitters at once;
//! * **live FAA airspace**: active TFRs with boundaries and time windows,
//!   prohibited / restricted areas, national security UAS flight
//!   restrictions, Class B/C/D, UAS facility map ceilings, FRIAs, stadiums;
//! * **Part 89 broadcast reports** per aircraft, **flight history and
//!   replay**, and **CoT / KML / GeoJSON export**.
//!
//! Plans and keys: <https://uas.tensorust.com/api/checkout?plan=pro&channel=crate-remoteid>. Set `TUAS_KEY` and:
//!
//! ```no_run
//! # fn main() -> Result<(), remoteid::pro::ProError> {
//! use remoteid::pro::{ProClient, Receiver};
//!
//! let pro = ProClient::from_env()?;
//! let pcap = std::fs::read("capture.pcap").unwrap();
//! let mut records = remoteid::pro::records_from_capture(&pcap, "north")?;
//! records.extend(remoteid::pro::records_from_capture(&std::fs::read("south.pcap").unwrap(), "south")?);
//! let report = pro.analyze(&records, &[
//!     Receiver { id: "north".into(), lat: 38.90, lon: -77.20 },
//!     Receiver { id: "south".into(), lat: 38.87, lon: -77.20 },
//! ])?;
//! for t in report["tracks"].as_array().unwrap() {
//!     println!("{} risk {} {}", t["uas_id"], t["risk"], t["anomalies"]);
//! }
//! # Ok(()) }
//! ```

use crate::{capture, Frame, Message, Transmitter};
use serde::Serialize;

/// Default service address.
pub const DEFAULT_BASE: &str = "https://uas.tensorust.com";

/// Where to get a key.
pub const PRICING_URL: &str = "https://uas.tensorust.com/api/checkout?plan=pro&channel=crate-remoteid&context=receiver-fusion";

/// A receiver's position, so the service can check claimed positions against it.
#[derive(Clone, Debug, Serialize)]
pub struct Receiver {
    /// The id used in [`ProRecord::receiver`].
    pub id: String,
    /// Latitude, degrees.
    pub lat: f64,
    /// Longitude, degrees.
    pub lon: f64,
}

/// One received frame as the service takes it: every message in the frame
/// merged, tagged with the receiver that heard it.
#[derive(Clone, Debug, Default, Serialize)]
#[allow(missing_docs)]
pub struct ProRecord {
    pub t_ms: u64,
    pub receiver: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rssi: Option<i8>,
    pub msgs: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uas_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_geo: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dir: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h_acc: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v_acc: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_lon: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_alt: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_loc_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_id: Option<String>,
}

fn text(b: &[u8]) -> Option<String> {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let s: String = String::from_utf8_lossy(&b[..end])
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

impl ProRecord {
    /// Folds one decoded message into the record.
    pub fn fold(&mut self, m: &Message) {
        match m {
            Message::BasicId(b) => {
                self.msgs.push("basic_id");
                if let Some(id) = text(&b.uas_id) {
                    self.uas_id = Some(id);
                }
                self.id_type = Some(format!("{:?}", b.id_type));
            }
            Message::Location(l) => {
                self.msgs.push("location");
                self.status = Some(format!("{:?}", l.status));
                if l.latitude != 0.0 || l.longitude != 0.0 {
                    self.lat = Some(l.latitude);
                    self.lon = Some(l.longitude);
                }
                self.alt_geo = l.altitude_geo;
                self.height = l.height;
                self.height_type = Some(format!("{:?}", l.height_type));
                self.speed = l.speed_horizontal;
                self.dir = l.direction;
                self.h_acc = Some(l.horizontal_accuracy.0);
                self.v_acc = Some(l.vertical_accuracy.0);
            }
            Message::Auth(_) => self.msgs.push("auth"),
            Message::SelfId(_) => self.msgs.push("self_id"),
            Message::System(s) => {
                self.msgs.push("system");
                if s.operator_latitude != 0.0 || s.operator_longitude != 0.0 {
                    self.op_lat = Some(s.operator_latitude);
                    self.op_lon = Some(s.operator_longitude);
                }
                self.op_alt = s.operator_altitude_geo;
                self.op_loc_type = Some(format!("{:?}", s.operator_location_type));
            }
            Message::OperatorId(o) => {
                self.msgs.push("operator_id");
                self.operator_id = text(&o.operator_id);
            }
        }
    }
}

fn tx_label(t: &Transmitter) -> String {
    let mac = |m: &[u8; 6]| {
        m.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    match t {
        Transmitter::Ble(m) => format!("ble:{}", mac(m)),
        Transmitter::Wifi(m) => format!("wifi:{}", mac(m)),
        Transmitter::Other(n) => format!("other:{n}"),
    }
}

/// Decodes a pcap / pcapng / RIDF capture into records for `receiver`.
pub fn records_from_capture(bytes: &[u8], receiver: &str) -> Result<Vec<ProRecord>, ProError> {
    let frames = capture::frames(bytes).map_err(|e| ProError::Capture(format!("{e:?}")))?;
    let mut out = Vec::with_capacity(frames.len());
    for f in &frames {
        let mut r = ProRecord {
            t_ms: f.time_us / 1000,
            receiver: receiver.to_string(),
            tx: Some(tx_label(&f.transmitter)),
            transport: Some(f.transport.name()),
            rssi: f.rssi_dbm,
            ..Default::default()
        };
        if let Ok(frame) = Frame::decode(&f.payload) {
            frame.for_each_message(|m| r.fold(&m));
        }
        if !r.msgs.is_empty() {
            out.push(r);
        }
    }
    Ok(out)
}

/// Errors from the Pro client.
#[derive(Debug)]
pub enum ProError {
    /// `TUAS_KEY` is not set.
    NoKey,
    /// The capture could not be read.
    Capture(String),
    /// The service answered with an error status (401 bad key, 403 lapsed
    /// subscription, 413 over a per-request limit, 429 monthly quota).
    Http(u16, String),
    /// Transport failure.
    Transport(String),
}

impl core::fmt::Display for ProError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ProError::NoKey => write!(f, "set TUAS_KEY to fuse observations from multiple receiver sites, cross-check claimed positions and produce one track per aircraft. UAS Pro ($149/month): {PRICING_URL}"),
            ProError::Capture(e) => write!(f, "capture: {e}"),
            ProError::Http(s, b) => write!(f, "UAS Pro HTTP {s}: {b}"),
            ProError::Transport(e) => write!(f, "UAS Pro transport: {e}"),
        }
    }
}

impl std::error::Error for ProError {}

/// A UAS Pro API client.
#[derive(Clone)]
pub struct ProClient {
    base: String,
    key: String,
}

impl core::fmt::Debug for ProClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct AnalyzeBody<'a> {
    records: &'a [ProRecord],
    receivers: &'a [Receiver],
}

impl ProClient {
    /// A client for `key` against the default service.
    pub fn new(key: impl Into<String>) -> Self {
        ProClient {
            base: DEFAULT_BASE.into(),
            key: key.into(),
        }
    }

    /// Reads `TUAS_KEY` (and optionally `TUAS_BASE`).
    pub fn from_env() -> Result<Self, ProError> {
        let key = std::env::var("TUAS_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())
            .ok_or(ProError::NoKey)?;
        let base = std::env::var("TUAS_BASE").unwrap_or_else(|_| DEFAULT_BASE.into());
        Ok(ProClient { base, key })
    }

    fn post(&self, path: &str, ct: &str, body: &[u8]) -> Result<ureq::Response, ProError> {
        match ureq::post(&format!("{}{}", self.base, path))
            .set("Authorization", &format!("Bearer {}", self.key))
            .set("Content-Type", ct)
            .set(
                "User-Agent",
                concat!("remoteid/", env!("CARGO_PKG_VERSION"), " pro"),
            )
            .send_bytes(body)
        {
            Ok(r) => Ok(r),
            Err(ureq::Error::Status(s, r)) => {
                Err(ProError::Http(s, r.into_string().unwrap_or_default()))
            }
            Err(e) => Err(ProError::Transport(e.to_string())),
        }
    }

    fn json(r: ureq::Response) -> Result<serde_json::Value, ProError> {
        let s = r
            .into_string()
            .map_err(|e| ProError::Transport(e.to_string()))?;
        serde_json::from_str(&s).map_err(|e| ProError::Transport(e.to_string()))
    }

    /// Fusion, spoofing and cloning analysis, airspace and Part 89 check of
    /// records from any number of receivers. Returns the service's JSON.
    pub fn analyze(
        &self,
        records: &[ProRecord],
        receivers: &[Receiver],
    ) -> Result<serde_json::Value, ProError> {
        let body = serde_json::to_vec(&AnalyzeBody { records, receivers })
            .map_err(|e| ProError::Transport(e.to_string()))?;
        Self::json(self.post("/api/v1/rid/analyze", "application/json", &body)?)
    }

    /// Fuse receiver captures and optionally return TAK CoT. Explicitly choose
    /// whether the service saves flight history.
    pub fn fuse(
        &self,
        records: &[ProRecord],
        receivers: &[Receiver],
        include_cot: bool,
        save_history: bool,
    ) -> Result<serde_json::Value, ProError> {
        let body = serde_json::to_vec(&AnalyzeBody { records, receivers })
            .map_err(|e| ProError::Transport(e.to_string()))?;
        if body.len() > 4_000_000 {
            return Err(ProError::Capture("fused batch exceeds 4 MB; select a shorter overlapping time window across the receivers".into()));
        }
        let path = format!(
            "/api/v1/rid/analyze?history={save_history}{}",
            if include_cot { "&include=cot" } else { "" }
        );
        Self::json(self.post(&path, "application/json", &body)?)
    }

    /// The same analysis as an HTML report (one section per aircraft).
    pub fn report_html(
        &self,
        records: &[ProRecord],
        receivers: &[Receiver],
    ) -> Result<String, ProError> {
        let body = serde_json::to_vec(&AnalyzeBody { records, receivers })
            .map_err(|e| ProError::Transport(e.to_string()))?;
        self.post("/api/v1/rid/analyze?format=html", "application/json", &body)?
            .into_string()
            .map_err(|e| ProError::Transport(e.to_string()))
    }

    /// Checks points `(lat, lon, geodetic altitude m, height above takeoff m)`
    /// against live FAA airspace, restrictions, facility map ceilings and TFRs.
    pub fn airspace(
        &self,
        points: &[(f64, f64, Option<f32>, Option<f32>)],
    ) -> Result<serde_json::Value, ProError> {
        let pts: Vec<serde_json::Value> = points
            .iter()
            .map(|(lat, lon, alt, h)| serde_json::json!({"lat": lat, "lon": lon, "alt_m": alt, "height_m": h}))
            .collect();
        let body = serde_json::to_vec(&serde_json::json!({ "points": pts }))
            .map_err(|e| ProError::Transport(e.to_string()))?;
        Self::json(self.post("/api/v1/airspace/check", "application/json", &body)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_from_bundled_capture() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/data/spoof/jjshoots_esp8266_beacon_4drones.pcap"
        );
        let recs = records_from_capture(&std::fs::read(dir).unwrap(), "rx").unwrap();
        assert!(recs.len() > 10);
        assert!(recs
            .iter()
            .any(|r| r.lat.is_some() && r.uas_id.is_some() || r.lat.is_some()));
        let j = serde_json::to_string(&recs[0]).unwrap();
        assert!(j.contains("\"receiver\":\"rx\""));
    }

    #[test]
    fn no_key_message_points_to_pricing() {
        assert!(ProError::NoKey.to_string().contains("uas.tensorust.com"));
    }
}
