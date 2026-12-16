//! Fuse two receivers' captures with Tensorust UAS Pro and print each
//! aircraft's risk, anomalies and airspace findings.
//!
//! ```text
//! TUAS_KEY=tuas_live_... cargo run --example pro_fusion --features pro -- north.pcap 38.90 -77.20 south.pcap 38.87 -77.20
//! ```
//! Get a key at https://uas.tensorust.com/#pricing.

use remoteid::pro::{records_from_capture, ProClient, Receiver};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 || args.len() % 3 != 0 {
        eprintln!("usage: pro_fusion <capture> <lat> <lon> [<capture> <lat> <lon> ...]");
        std::process::exit(2);
    }
    let pro = ProClient::from_env()?;
    let mut records = Vec::new();
    let mut receivers = Vec::new();
    for (i, c) in args.chunks(3).enumerate() {
        let id = format!("rx{}", i + 1);
        records.extend(records_from_capture(&std::fs::read(&c[0])?, &id)?);
        receivers.push(Receiver {
            id,
            lat: c[1].parse()?,
            lon: c[2].parse()?,
        });
    }
    let r = pro.analyze(&records, &receivers)?;
    println!("{}", r["summary"]);
    for t in r["tracks"].as_array().into_iter().flatten() {
        println!(
            "{} risk {}",
            t["uas_id"].as_str().unwrap_or("(no id)"),
            t["risk"]
        );
        for a in t["anomalies"].as_array().into_iter().flatten() {
            println!("  {} {}: {}", a["severity"], a["code"], a["detail"]);
        }
        for h in t["airspace"].as_array().into_iter().flatten() {
            println!(
                "  airspace {} {}: {}",
                h["severity"], h["name"], h["detail"]
            );
        }
    }
    Ok(())
}
