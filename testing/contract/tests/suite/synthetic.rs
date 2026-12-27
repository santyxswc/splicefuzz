/*
 * @file synthetic.rs
 * @brief The synthetic target keeps the contract.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The synthetic target keeps the contract.

use splicefuzz_contract::{Outcome, Point, check};

use crate::support::{REASON, Synthetic};

#[test]
fn the_synthetic_target_keeps_the_contract() {
    let report = check(&Synthetic::new(|target, _: &_| target));
    println!("{report}");
    report.assert_kept();
    assert_eq!(report.ran(), 34);
    assert_eq!(
        report.skipped(),
        [
            "writes through a bad pointer",
            "hangs and ignores SIGTERM",
            "leaves a child and exits",
            "leaves a child and aborts",
            "leaves a child and hangs",
            "leaves a child in its own session and exits",
            "leaves a child in its own session and aborts",
            "leaves a child in its own session and hangs",
            "tells comparisons only if it is asked",
            "forgets the comparisons",
            "repeats the comparisons",
        ]
    );
    // The reader of the report sees them, and why.
    let text = report.to_string();
    let lines = text.lines().filter(|line| line.starts_with("skipped "));
    assert_eq!(lines.filter(|line| line.ends_with(REASON)).count(), 8);
    assert!(text.ends_with("34 cases run, 0 broken, 11 skipped"));
    for case in &report.cases {
        let kept = matches!(case.outcome, Outcome::Kept | Outcome::Skipped(REASON));
        // It tells no comparisons.
        assert_eq!(kept, case.point != Point::Comparisons, "{}", case.name);
    }
}
