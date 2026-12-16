//! Score out of 100 from finding weights.

use serde::{Deserialize, Serialize};

use crate::finding::{GuardFinding, Status};

/// Weighted score and the counts behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Score {
    /// Integer 0..=100. Skipped findings are left out.
    pub value: u32,
    /// Sum of weights for passed findings.
    pub passed_weight: u32,
    /// Sum of weights for failed findings.
    pub failed_weight: u32,
    /// Sum of weights for unknown findings.
    pub unknown_weight: u32,
    /// Number of failed findings.
    pub failed_count: u32,
    /// Number of unknown findings.
    pub unknown_count: u32,
}

impl Score {
    /// How many things need attention (failed + unknown).
    #[must_use]
    pub const fn things_to_fix(self) -> u32 {
        self.failed_count.saturating_add(self.unknown_count)
    }
}

/// Computes the score. Same findings always produce the same score.
///
/// `score = 100 * passed_weight / (passed + failed + unknown)` with integer
/// division. Skipped findings are left out. When nothing is scored, returns 100.
#[must_use]
pub fn score_of(findings: &[GuardFinding]) -> Score {
    let mut passed_weight = 0_u32;
    let mut failed_weight = 0_u32;
    let mut unknown_weight = 0_u32;
    let mut failed_count = 0_u32;
    let mut unknown_count = 0_u32;

    for finding in findings {
        let w = finding.severity.weight();
        match finding.status {
            Status::Pass => passed_weight = passed_weight.saturating_add(w),
            Status::Fail => {
                failed_weight = failed_weight.saturating_add(w);
                failed_count = failed_count.saturating_add(1);
            }
            Status::Unknown => {
                unknown_weight = unknown_weight.saturating_add(w);
                unknown_count = unknown_count.saturating_add(1);
            }
            Status::Skip => {}
        }
    }

    let scored = passed_weight
        .saturating_add(failed_weight)
        .saturating_add(unknown_weight);
    let value = if scored == 0 {
        100
    } else {
        (100_u32.saturating_mul(passed_weight)) / scored
    };

    Score {
        value,
        passed_weight,
        failed_weight,
        unknown_weight,
        failed_count,
        unknown_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Actor, SeverityJson};
    use crate::label::Label;

    fn finding(status: Status, severity: SeverityJson) -> GuardFinding {
        GuardFinding {
            id: "T-1".into(),
            status,
            severity,
            label: Label::Must,
            title: "t".into(),
            explanation: "e".into(),
            fix_id: None,
            next_step: Actor::Owner,
            detail: None,
        }
    }

    #[test]
    fn identical_input_identical_score() {
        let findings = vec![
            finding(Status::Pass, SeverityJson::High),
            finding(Status::Fail, SeverityJson::Medium),
            finding(Status::Skip, SeverityJson::Low),
        ];
        assert_eq!(score_of(&findings), score_of(&findings));
        // 10 / (10+5) * 100 = 66
        assert_eq!(score_of(&findings).value, 66);
        assert_eq!(score_of(&findings).things_to_fix(), 1);
    }

    #[test]
    fn skipped_left_out() {
        let only_skip = vec![finding(Status::Skip, SeverityJson::High)];
        assert_eq!(score_of(&only_skip).value, 100);
    }
}
