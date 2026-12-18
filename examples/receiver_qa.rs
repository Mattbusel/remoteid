use remoteid::{capture, TrackerConfig, Verdict};
fn main() -> Result<(), String> {
    let mut failed = false;
    let mut total = 0;
    for arg in std::env::args().skip(1) {
        let (label, path) = arg
            .split_once('=')
            .ok_or("expected flagged=path or clear=path")?;
        let expected = match label {
            "flagged" => true,
            "clear" => false,
            _ => return Err("unknown label".into()),
        };
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        let frames = capture::frames(&bytes).map_err(|e| format!("{e:?}"))?;
        let t = capture::track(&frames, TrackerConfig::default(), true);
        let mut count = 0;
        let mut alerts = 0;
        for (_, u) in t.iter() {
            count += 1;
            if matches!(u.assessment.verdict, Verdict::Suspicious | Verdict::Spoofed) {
                alerts += 1
            }
        }
        let ok = count > 0
            && if expected {
                alerts == count
            } else {
                alerts == 0
            };
        total += 1;
        println!("{{\"case\":{total},\"expected\":\"{label}\",\"tracks\":{count},\"alerts\":{alerts},\"pass\":{ok}}}");
        failed |= !ok;
    }
    if total == 0 || failed {
        return Err("receiver QA failed".into());
    }
    Ok(())
}
