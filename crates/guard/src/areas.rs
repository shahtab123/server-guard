//! `guard areas`: the check results grouped by what an auditor or customer asks about, with the matching
//! SOC 2 criterion and ISO 27001:2022 control named. A guide for talking to an auditor, not an audit.

use std::path::Path;

use crate::check::{CheckOptions, CheckReport, kev_options, run_check_on_root};
use crate::finding::Status;

/// Area name, SOC 2 criterion, ISO 27001:2022 control.
pub type Area = (&'static str, &'static str, &'static str);

const LOGIN: Area = ("Who can log in", "CC6.1", "A.5.15, A.8.5");
const REACH: Area = ("What the internet can reach", "CC6.6", "A.8.20");
const CURRENT: Area = ("Keeping software up to date", "CC7.1", "A.8.8");
const WATCH: Area = ("Seeing a break-in", "CC7.2", "A.8.15, A.8.16");
const SECRETS: Area = ("Protecting secrets", "CC6.1", "A.5.17");
const SETTINGS: Area = ("Safe settings", "CC7.1", "A.8.9");

/// Which area a finding belongs to.
#[must_use]
pub fn area_of(id: &str) -> Area {
    match id {
        "EXP-SECRET-001" => SECRETS,
        "EXP-KEV-001" | "OS-001" => CURRENT,
        "PERS-001" | "PERS-002" | "LOG-001" | "TIME-001" => WATCH,
        _ if id.starts_with("SSH-") || id.starts_with("ACCT-") => LOGIN,
        _ if id.starts_with("UPD-") => CURRENT,
        _ if id.starts_with("FW-")
            || id.starts_with("NET-")
            || id.starts_with("EXP-")
            || id.starts_with("CONT-")
            || id == "WEB-001" =>
        {
            REACH
        }
        _ => SETTINGS,
    }
}

/// The report text.
#[must_use]
pub fn render(r: &CheckReport) -> String {
    let mut areas: Vec<(Area, u32, u32, Vec<String>)> = Vec::new();
    for f in r.findings.iter().filter(|f| f.status != Status::Skip) {
        let a = area_of(&f.id);
        let i = areas.iter().position(|x| x.0.0 == a.0).unwrap_or_else(|| {
            areas.push((a, 0, 0, Vec::new()));
            areas.len() - 1
        });
        match f.status {
            Status::Pass => areas[i].1 += 1,
            _ => {
                areas[i].2 += 1;
                areas[i].3.push(f.title.clone());
            }
        }
    }
    let mut s = String::from(
        "Your results grouped by what an auditor or customer asks about.\nThis is a guide for talking to them, not an audit or a certificate.\n\n",
    );
    for ((name, soc, iso), ok, bad, titles) in &areas {
        s.push_str(&format!(
            "{name}  (SOC 2 {soc}; ISO 27001 {iso})\n  {ok} fine, {bad} to fix\n"
        ));
        for t in titles {
            s.push_str(&format!("  - {t}\n"));
        }
        s.push('\n');
    }
    s
}

/// `sudo guard areas`.
pub fn cli() -> anyhow::Result<u8> {
    anyhow::ensure!(crate::root::running_as_root(), "this needs sudo");
    let options = CheckOptions {
        kev: kev_options(None, None, false, false, None),
        breakin: false,
    };
    print!("{}", render(&run_check_on_root(Path::new("/"), &options)?));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_land_in_sensible_areas() {
        assert_eq!(area_of("SSH-003").0, "Who can log in");
        assert_eq!(area_of("CONT-002").0, "What the internet can reach");
        assert_eq!(area_of("UPD-003").0, "Keeping software up to date");
        assert_eq!(area_of("LOG-001").0, "Seeing a break-in");
        assert_eq!(area_of("EXP-SECRET-001").0, "Protecting secrets");
        assert_eq!(area_of("FILE-002").0, "Safe settings");
    }
}
