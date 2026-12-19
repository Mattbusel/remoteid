# remoteid | Remote ID spoof detection for receiver QA

Test ASTM F3411 Remote ID receivers against labeled PCAP captures before shipping firmware. Decode broadcasts, inspect spoofing signals and verify DRIP signatures in Rust.

**Run `receiver-qa` without Rust** · [Linux x64](https://github.com/Mattbusel/remoteid/releases/download/receiver-qa-v0.5.1/receiver-qa-linux-x64) · [Windows x64, unsigned](https://github.com/Mattbusel/remoteid/releases/download/receiver-qa-v0.5.1/receiver-qa-windows-x64.exe) · [SHA-256](https://github.com/Mattbusel/remoteid/releases/download/receiver-qa-v0.5.1/SHA256SUMS)

[Claude Code and Codex plugin](plugins/receiver-replay/) · [GitHub Actions workflow](#github-actions) · [Homebrew and Scoop](#prebuilt-cli) · [Spoof replay on GitHub Marketplace](https://github.com/marketplace/actions/remote-id-spoof-replay)

**Try it locally** with stable Rust and Cargo from [the repository](https://github.com/Mattbusel/remoteid). Run these commands from the repository root.

```sh
cargo run --example receiver_qa -- flagged=tests/data/spoof/cdc_wifi_random3.pcap clear=tests/data/odid_wifi_sample.pcap
```

**Sample result** — 3 alerts across 3 tracks in the flagged capture and 0 across 1 control track.

Use one label per capture. Every retained track must match it. Suspicious and Spoofed count as alerts. Empty captures fail. The tracker uses capture time as UTC. These fixtures test the library, and a clean result cannot establish identity.

OpenDroneID Receiver for Android displays nearby broadcasts. Use this replay check to catch changes to alert behavior in CI.

[Explore multi-sensor fusion in UAS Pro](https://uas.tensorust.com/?utm_source=remoteid&utm_campaign=receiver_qa#pricing) · [Start UAS Pro](https://uas.tensorust.com/api/checkout?plan=pro&channel=crate-remoteid)

## GitHub Actions

Use separate captures with at least one track each. A flagged capture must flag every track. A clean capture must flag none. This tests the bundled detector against recorded data.

Save [the workflow](https://github.com/Mattbusel/remoteid/blob/main/examples/receiver-qa.yml) as `.github/workflows/receiver-qa.yml` on your default branch. Select **Actions → Remote ID receiver QA → Run workflow**. The checkout loads this project’s fixtures. Remove the `repository` and `ref` lines and set both paths to use files from your own checkout. The action verifies the Linux x64 executable against a pinned SHA-256 before running it. Remove the upload step for sensitive reports. You can read the file in the same job with `${{ steps.check.outputs.report }}`.

```yaml
name: Remote ID receiver QA
on: [workflow_dispatch]
permissions:
  contents: read
jobs:
  receiver-qa:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          persist-credentials: false
          repository: Mattbusel/remoteid
          ref: 53ab7f3f070f2c6efc57548188143d045c236133
      - uses: Mattbusel/remoteid/actions/receiver-qa@53ab7f3f070f2c6efc57548188143d045c236133
        id: check
        with:
          flagged: 'tests/data/spoof/cdc_wifi_random3.pcap'
          clear: 'tests/data/odid_wifi_sample.pcap'
      - name: Save JSONL
        if: always() && steps.check.outputs.report != ''
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: receiver-qa
          path: ${{ steps.check.outputs.report }}
          retention-days: 3
```

## Prebuilt CLI

Test receiver alerts against two labeled PCAP captures. A missed alert or a false positive fails the run.

Linux x86-64 with Homebrew and glibc 2.35 or later

```sh
brew install mattbusel/tap/receiver-qa
receiver-qa flagged=spoof.pcap clear=control.pcap
```

Windows x64 with Scoop

```powershell
scoop bucket add mattbusel https://github.com/Mattbusel/scoop-bucket
scoop install mattbusel/receiver-qa
```

Use the paths to your two labeled captures in place of `spoof.pcap` and `control.pcap`. For a direct download, verify [the checksum](https://github.com/Mattbusel/remoteid/releases/download/receiver-qa-v0.5.1/SHA256SUMS) before running the binary. On Linux, run `chmod +x receiver-qa-linux-x64` and use `./receiver-qa-linux-x64` in place of `receiver-qa`.

[Compare shared positions across receiver captures](https://uas.tensorust.com/receiver-overlap)

## Library and installation

[![crates.io](https://img.shields.io/crates/v/remoteid.svg)](https://crates.io/crates/remoteid)
[![downloads](https://img.shields.io/crates/d/remoteid.svg)](https://crates.io/crates/remoteid)
[![docs.rs](https://docs.rs/remoteid/badge.svg)](https://docs.rs/remoteid)
[![license](https://img.shields.io/crates/l/remoteid.svg)](LICENSE)
[![CI](https://github.com/Mattbusel/remoteid/actions/workflows/ci.yml/badge.svg)](https://github.com/Mattbusel/remoteid/actions/workflows/ci.yml)

**If your receiver can't say SPOOFED, *it's a fake-drone amplifier.*** Remote ID is a broadcast, not a proof: a five-dollar board can put a drone that isn't there on a security screen. We threw 10 fake drones at the open-source receivers people run and not one raised a flag. remoteid decodes the FAA and EU formats from real Bluetooth and Wi-Fi frames, checks DRIP signatures, and hands back a verdict on every transmitter.

| **10 of 10** | **13,404** | **1,019** | **Byte-exact** |
|---|---|---|---|
| [spoofed drones flagged; 8 open-source receivers flagged 0](https://github.com/Mattbusel/remoteid/blob/main/docs/receivers.md) | [crates.io downloads](https://crates.io/crates/remoteid) | [PyPI downloads in the last month](https://pypistats.org/packages/remoteid) | [checked against the opendroneid reference on every push](https://github.com/Mattbusel/remoteid/blob/main/docs/testing.md) |

```sh
cargo add remoteid
```

ASTM F3411-22a · ASD-STAN EN 4709-002 · DRIP (RFC 9575) · no_std, no dependencies, forbid(unsafe) · microcontrollers and the browser · [Live demo](https://mattbusel.github.io/drone-demos/)

**Already done.**

- **10 fakes, 8 receivers, 0 flags. Then 10 of 10.** Built from the public source of two spoofing tools and replayed through receivers of 14 to 2,479 stars; 62 of 80 pairs showed the fake as real. [Every row, reproducible.](https://github.com/Mattbusel/remoteid/blob/main/docs/receivers.md)
- **Put your receiver on the board.** `remoteid-replay run --link wifi --receiver "<yours> {capture}" --card my-card` grades your detector on the same 10 spoofed drones and writes a card of the result, next to the receivers above. [How](https://github.com/Mattbusel/remoteid/blob/main/docs/receivers.md#put-your-receiver-on-the-board)
- **Byte-exact with the reference.** Every decoded field is checked against opendroneid-core-c on the public sample captures, rebuilt in CI on every push.
- **From microcontroller to browser.** no_std and dependency-free, it builds for thumbv7em and wasm32; four crates build on it.

**Where this goes.**

- **Trust, not just detection.** Built so every drone on a screen carries a verdict on whether it is real.
- **Counter-UAS on commodity hardware.** Where this goes: spoof-aware detection on the receivers sites already own.

> **UAS Pro:** Multi-sensor Remote ID fusion and spoofing analysis, live FAA airspace and TFR checks, Part 89 reports, MISB KLV conformance and repair, over API and MCP. [See UAS Pro](https://uas.tensorust.com)

Project site: https://mattbusel.github.io/remoteid/

## Quick look

![remoteid decoding drone Remote ID broadcasts and grading every transmitter](docs/demo.gif)

## Watch: 45 seconds, what this actually does

[![Watch the film](docs/film-poster.png)](https://mattbusel.github.io/drone-demos/watch.html)

Drone Remote ID (ASTM F3411-22a and ASD-STAN EN 4709-002, the FAA and EU
formats) in `no_std`, dependency-free, `#![forbid(unsafe_code)]` Rust: it
pulls the broadcast out of real Bluetooth and Wi-Fi frames, checks DRIP
(IETF RFC 9575, Ed25519) signatures when present, and hands back a verdict
on every transmitter instead of a map pin you are expected to trust. Every
decoded field is checked against the `opendroneid-core-c` reference library
on the public Open Drone ID sample captures, and CI rebuilds that library
and re-runs the comparison on every push. It builds for microcontrollers
(`thumbv7em-none-eabihf`) and the browser (`wasm32-unknown-unknown`).

**We threw 10 fake drones at the open-source Remote ID receivers people
actually run. Not one raised a flag.**

Your drone detector believes whatever the air tells it. Remote ID is a
broadcast, not a proof: any serial number, any position, any pilot
location, typed into a laptop script or a five dollar ESP8266. We built the
10 fakes from the public source of two spoofing tools and replayed them
through eight open-source receivers, 14 to 2,479 GitHub stars. If your
receiver can't say SPOOFED, it is a fake-drone amplifier: it takes an
attacker's broadcast and puts it on a security screen as a real aircraft.

| | Spoofed transmitters flagged | Shown to the user as real drones |
|---|---|---|
| Eight open-source receivers, combined | **0 of 10** | **62 of 80** receiver and transmitter pairs |
| The one receiver with a spoof check | 0 of 10 | 7 of 10 (it checks for an operator more than 15 km away; the spoofers put the operator next to the drone) |
| **remoteid** | **10 of 10** | **0** (real captures: 2 of 2 shown, none flagged) |

Every row, commit and file:line, with the command that reproduces it:
[docs/receivers.md](docs/receivers.md). Of the 18 pairs that did not
appear as drones, none were caught: they were never decoded. One ESP32
scanner reboots on the first Wi-Fi NAN frame it hears.

The hard part is not the format. The FAA rule makes drones broadcast who
they are and where the pilot stands, and nothing makes that broadcast
signed or checked. Authentication is an optional message, and the IETF says
it plainly: "even the most basic datum, the UAS ID itself, can be merely an
unsubstantiated claim" ([RFC 9153](https://www.rfc-editor.org/rfc/rfc9153)).
A receiver that only decodes is a parser with a map. It puts any serial
number anyone types into a five dollar board on a security dashboard, as a
real aircraft, with a real pilot location. If your product shows a drone
without saying whether to believe it, it is repeating the attacker.

remoteid takes the other side:

* **Every transmitter gets a verdict**: Authenticated, Plausible,
  Suspicious or Spoofed, with the reasons. No verdict is not an option.
* **DRIP signatures are checked** (IETF RFC 9575, Ed25519) when present,
  and Authenticated requires a receiver clock, so a replayed signature does
  not pass.
* **It still flags all 12 corpus spoofers with its spoofer fingerprints
  turned off**, so the result is not a rule written against two tools.
* **Your CI can fail on it.** `remoteid-replay` feeds the spoof corpus and
  real captures through any receiver that prints JSON and exits 1 when it
  accepts a spoofed transmitter:

```sh
cargo install remoteid --features cli
remoteid-replay run --receiver "python my_receiver.py --pcap {capture}"
```

```yaml
# GitHub Actions: the job fails when your receiver believes a spoofer
- uses: Mattbusel/remoteid@v0.3.2
  with:
    receiver: python my_receiver.py --pcap {capture}
```

Contract, options and the action: [docs/replay.md](docs/replay.md).

## Used by

* [dougborg/AirHound](https://github.com/dougborg/AirHound), an RF
  surveillance detection toolkit with ESP32 firmware, decodes Remote ID
  with remoteid (`default-features = false`).
* Listed as the Rust implementation in the
  [Open Drone ID reference C library](https://github.com/opendroneid/opendroneid-core-c#rust),
  whose decoder this crate is checked against field by field.

## What it is

Drone Remote ID for Rust. It decodes and encodes the broadcast messages of
**ASTM F3411-22a** and **ASD-STAN EN 4709-002** (the FAA and EU Remote ID
formats, implemented in C by [Open Drone ID](https://github.com/opendroneid)),
pulls them out of real radio frames, and judges whether to believe them
(`trust`: spoofed, suspicious, plausible or DRIP-authenticated, with the
reasons):

| Transport | Function |
|---|---|
| Bluetooth 4 legacy advertising | `ble::find_in_advertising_data`, `ble::parse_service_data` |
| Bluetooth 5 extended / long range | same functions; the payload is a message pack |
| Wi-Fi Beacon vendor element | `wifi::parse_frame`, `wifi::find_in_elements` |
| Wi-Fi NAN service discovery | `wifi::parse_frame`, `wifi::parse_nan_action` |
| Monitor mode captures | `wifi::strip_radiotap` (drops the FCS too) |
| pcap, pcapng and RIDF files | `capture::frames`, `capture::track` (std) |
| French beacon (pre-EU format) | `france::find_in_elements` |
| DJI DroneID, OcuSync (from an SDR demodulator) | `dji::FlightInfo::decode` |
| DJI DroneID, AntSDR TCP reports | `dji::antsdr::next_frame`, `dji::antsdr::Report` |
| DJI DroneID, Wi-Fi beacon element | `dji::find_in_elements` |

The core is pure Rust, no dependencies, `no_std`, no allocation outside the
optional `Tracker`, `#![forbid(unsafe_code)]`. It builds for
microcontrollers (`thumbv7em-none-eabihf`) and for the browser
(`wasm32-unknown-unknown`).

## How it works: watch the bytes decode

You are watching the real wire bytes of a real frame resolve into the decoded fields, the decode this crate performs. Two pieces: the real 91-byte DJI DroneID OcuSync payload resolving to serial, model, aircraft position AND the pilot phone position with the CRC verifying; and a 25-byte ASTM F3411 Basic ID message resolving to the drone serial. Both decoded by this crate.

![DJI DroneID 91-byte OcuSync payload decoding to serial, model, aircraft and pilot position with the CRC verifying](docs/bit-dji-droneid.gif)

Live: [mattbusel.github.io/drone-demos/bits/dji-droneid](https://mattbusel.github.io/drone-demos/bits/dji-droneid/)

![ASTM F3411 25-byte Basic ID message decoding to the drone serial](docs/bit-f3411-basic-id.gif)

Live: [mattbusel.github.io/drone-demos/bits/f3411-basic-id](https://mattbusel.github.io/drone-demos/bits/f3411-basic-id/)

## Use

```toml
[dependencies]
remoteid = "0.4"
```

Bluetooth (for example service data from `btleplug` for UUID `0xFFFA`):

```rust
use remoteid::{ble, Frame, Message};

fn on_service_data(data: &[u8]) {
    let Ok(rid) = ble::parse_service_data(data) else { return };
    match rid.frame() {
        Ok(Frame::Message(Message::Location(loc))) if loc.is_plausible() => {
            println!("{:?} at {:?}, {:?} m", loc.status, loc.position(), loc.altitude_geo);
        }
        Ok(frame) => frame.for_each_message(|m| println!("{m:?}")),
        Err(e) => eprintln!("not decodable: {e}"),
    }
}
```

Wi-Fi monitor mode (radiotap frames from pcap, `libpcap`, or an ESP32):

```rust
use remoteid::{wifi, Tracker};

fn on_packet(tracker: &mut Tracker, radiotap_frame: &[u8], now_ms: u64) {
    let Ok(frame) = wifi::strip_radiotap(radiotap_frame) else { return };
    if let Ok(rid) = wifi::parse_frame(frame) {
        let uas = tracker.ingest_wifi(&rid, now_ms);
        println!("{:?}: {:?}", uas.data.primary_id(), uas.data.location.as_ref().and_then(|l| l.position()));
    }
}
```

Transmitting (for example from a Bluetooth 4 beacon):

```rust
use remoteid::{ble, BasicId, IdType, Message, UaType};

let id = BasicId::new(IdType::SerialNumber, UaType::HelicopterOrMultirotor, "1596F35074529ABCDEFG")?;
let mut adv = [0u8; 31];
let n = ble::write_advertising_data(0, &Message::BasicId(id).encode()?, &mut adv)?;
assert_eq!(n, 31);
# Ok::<(), remoteid::Error>(())
```

A complete program that reads a capture and prints every aircraft is in
[`examples/pcap_tracker.rs`](examples/pcap_tracker.rs):

```text
$ cargo run --example pcap_tracker -- tests/data/odid_wifi_bcn_sample.pcap
Wifi([132, 204, 168, 96, 67, 36])
  id:        Some("MFG1A0123456789")
  operator:  Some("GBR-OP-123ABCD")
  self id:   Some("Recreational")
  status:    Undeclared
  position:  Some((45.5470818, -122.9668346))
  alt geo:   Some(237.0) m, height Some(100.0) m
  speed:     Some(20.5) m/s, track Some(280.0) deg
  operator position: Some((45.5443876, -122.9726866))
  frames:    21 received, 2 est. missed, 0 duplicates, 0 undecodable
```

## Three questions an operator actually asks

Decoding gives you fields. Standing next to a fence, a counter-UAS or security
operator needs answers. From the frames this crate already decodes:

* **Where did it launch from?** The System message tags its operator position
  as the takeoff point, a live pilot fix, or a fixed station.
  `System::takeoff_position` (or `UasData::takeoff_position`) returns the
  launch point *only* when the tag says takeoff, so you can send someone to the
  launch site rather than chasing the aircraft. `pilot_position` is the live
  operator fix, kept separate and never a guess.
* **Who is flying it?** `UasData::operator_identity` resolves the Operator ID
  registration string into the registering country and the clean registration
  body, from the EN 4709-002 ISO 3166-1 alpha-3 prefix: `FIN...` reads as
  Finland, `GBR...` as the United Kingdom. An unknown prefix is left whole; it
  never claims the registration is real (that is what `trust` is for).
* **Where is it heading?** `TrackedUas::heading_deg` and `Trajectory` build a
  ground-track heading from consecutive Location fixes, and `trend_to` says
  whether the drone is `Closing` on or `Opening` from a point you care about.
  A hovering or static emitter gives `None`, not a heading invented from GNSS
  jitter.

```rust
use remoteid::{RangeTrend, TrackedUas};

// A fence, a crowd, a runway threshold: the point you are protecting.
fn brief(uas: &TrackedUas, guard_lat: f64, guard_lon: f64) {
    if let Some((lat, lon)) = uas.data.takeoff_position() {
        println!("launched from {lat:.5}, {lon:.5}");
    }
    if let Some(id) = uas.data.operator_identity() {
        println!("operator: {} ({})", id.registration, id.country.unwrap_or("unknown country"));
    }
    if let Some(hdg) = uas.heading_deg() {
        println!("heading {hdg:.0} deg");
    }
    match uas.trajectory.trend_to(guard_lat, guard_lon, 5.0) {
        Some(RangeTrend::Closing) => println!("CLOSING on the guarded point"),
        Some(RangeTrend::Opening) => println!("moving away"),
        _ => {}
    }
}
```

## What you get

* All six message types (Basic ID, Location, Auth, Self ID, System,
  Operator ID) and message packs, decode and encode. Unknown values
  ("no value" sentinels such as direction 361 or altitude -1000 m) decode to
  `None`; reserved enum codes are kept as `Other(u8)` so nothing is lost.
* `Location::check()` reports out of range values. The decoder accepts any
  bit pattern, as the C library does, so corrupted or spoofed frames still
  decode; call `check()` before you plot them.
* `BasicId::serial_number()` splits and validates ANSI/CTA-2063-A serial
  numbers (manufacturer code, length character, serial).
* `UasData` merges messages into one record per aircraft and joins
  multi-page authentication data (`auth_data`). With the `verify` feature,
  DRIP (RFC 9575) Ed25519 signatures are checked ([docs/drip.md](docs/drip.md));
  other schemes plug in through `auth::AuthScheme`.
* `trust` grades every transmitter `Authenticated`, `Plausible`,
  `Suspicious` or `Spoofed`, with the reasons ([docs/trust.md](docs/trust.md)).
* `Tracker` (with the default `std` feature) keys aircraft by radio address,
  counts duplicate and missed frames from the message counters, and expires
  aircraft that went quiet. It takes timestamps from the caller, so a
  replayed capture behaves the same as a live receiver.
* `serde` feature for `Serialize` / `Deserialize` on the decoded types.

## How it is tested

* **Against the reference C library.** Every distinct message in the three
  public Open Drone ID sample captures (82 messages, some of them corrupted
  in the air) was decoded by `opendroneid-core-c`; the test suite checks
  that this crate produces the same value for every field. Every one of the
  336 message packs is accepted or rejected exactly as the C library does.
  CI rebuilds the C library and regenerates these files on every push.
* **On real captures, end to end.** Wi-Fi Beacon, Wi-Fi NAN and Bluetooth 5
  long range captures go through `strip_radiotap` / `parse_frame` /
  `find_in_advertising_data` into the tracker. In the long range capture,
  the 28 frames the sniffer marked with a bad CRC are exactly the 28 frames
  the tracker reports as missed from counter gaps.
* **Round trips.** Values on the transmitted grid survive encode then
  decode exactly, and the Wi-Fi sample messages re-encode to the bytes that
  were on the air.
* **Random input.** 200,000 random and header-biased buffers through every
  parser, with no panic.

See [docs/testing.md](docs/testing.md) for how to regenerate the reference
data, [docs/format.md](docs/format.md) for the byte layouts, and
[docs/integration.md](docs/integration.md) for using it inside another
project (features, the API to depend on, MSRV, versioning).

## DJI DroneID

Many of the drones a detector sees are DJI, and DJI aircraft send their
own DroneID frames, on models sold before Remote ID and alongside it on
newer ones. A
detector that only reads ASTM Remote ID misses the pilot position DroneID
carries. The `dji` module decodes it:

* **OcuSync** (Mini 2, Mavic Air 2, Air 2S, Mavic 3 and most models since
  2019): give `FlightInfo::decode` the 91 bytes your SDR demodulator
  produced (for example the NDSS 2023 receiver from Ruhr University Bochum).
  The CRC is checked, so a demodulation error is an `Err`, not a drone in
  the wrong place.
* **AntSDR** DroneID firmware: `antsdr::next_frame` splits the TCP stream,
  `antsdr::Report` decodes each report.
* **Wi-Fi** DJI models: `dji::find_in_elements` reads the beacon vendor
  element (OUI `26:37:12`), flight telemetry and the user entered flight
  purpose.

```rust
use remoteid::dji::{self, FlightInfo, WifiDroneId};
use remoteid::{Tracker, Transmitter};

fn on_ocusync(tracker: &mut Tracker, payload: &[u8], now_ms: u64) {
    let Ok(f) = FlightInfo::decode(payload) else { return };
    println!(
        "{} {:?} at {:?}, pilot at {:?}",
        f.product_name().unwrap_or("DJI"),
        f.serial_str(),
        f.position(),
        f.pilot_position(),
    );
    // Same tracker, trust verdicts and aircraft.json as Remote ID aircraft.
    tracker.ingest_dji(Transmitter::Other(f.key()), &f, now_ms);
}

fn on_beacon(tagged_params: &[u8]) {
    if let Some(WifiDroneId::FlightInfo(f)) = dji::find_in_elements(tagged_params) {
        println!("{:?} home {:?}", f.serial_str(), f.home_position());
    }
}
```

What it gets right: coordinates are converted exactly (radians times 1e7;
the usual `/ 174533` shortcut is off by about 2 m), positions of 0, 0 are
`None` instead of a drone in the Gulf of Guinea, encrypted serials come back
as `None` instead of garbage text, and fields whose units nobody has
established publicly (altitude, height, velocities, state flags) are kept
raw instead of guessed. Tested against payloads demodulated from the NDSS
2023 sample captures: the CRC verdict matches the reference receiver on all
9 frames, and every field of the Mavic Air 2 frame is checked.

## Status

0.3: the message layer and transports are complete and checked against the
reference; trust verdicts and DRIP verification came in 0.2, the replay gate
and GitHub Action in 0.3, DJI DroneID decoding in 0.3.3. Not included yet: MAVLink `OPEN_DRONE_ID_*` conversion (the
MAVLink messages carry the same 25 byte payloads, so `Message::decode` works
on their data fields directly) and Network Remote ID (ASTM F3411 NetRID
JSON).

## License

MIT. The sample captures in `tests/data` come from
[opendroneid/wireshark-dissector](https://github.com/opendroneid/wireshark-dissector)
under the Apache License 2.0 (`tests/data/LICENSE-APACHE-opendroneid`); they
are not part of the published crate. The DJI DroneID test payloads in
`tests/data/dji_droneid_payloads.txt` were demodulated from the sample
captures of [RUB-SysSec/DroneSecurity](https://github.com/RUB-SysSec/DroneSecurity)
with its offline receiver; they are not part of the published crate either.

## Fuse simultaneous captures from multiple receiver sites

To check how often multiple receivers heard the same positions, [compare captures with UAS Pro or Fleet](https://uas.tensorust.com/receiver-overlap). This separate browser tool uploads raw files only when you submit them, up to 4 MB combined. Use approved recordings only. It returns aggregate counts for each pair without saving flights, opening incidents or triggering alerts. A low overlap can reflect different capture windows or clocks.

If you have two simultaneous receiver recordings, individual verdicts do not correlate aircraft tracks or check receiver geometry. Use the local preview to validate both recordings, then use the hosted UAS fusion service to produce unified tracks (JSON or TAK CoT).

```sh
cargo install remoteid --features cli,pro
remoteid-replay fuse --capture north=north.pcap --capture south=south.pcap --preview
export TUAS_KEY=...
remoteid-replay fuse --capture north=north.pcap --capture south=south.pcap --position north=38.9,-77.0 --position south=38.8,-77.0 --cot
```

The preview processes captures locally. The authenticated fusion command sends decoded records to the UAS service. Flight history is saved only when requesting `--save-history`. [Pro supports eight receiver sites ($149/month)](https://uas.tensorust.com/api/checkout?plan=pro&channel=crate-remoteid&context=receiver-fusion) and [Fleet supports 64 ($599/month)](https://uas.tensorust.com/api/checkout?plan=fleet&channel=crate-remoteid&context=receiver-fusion).
