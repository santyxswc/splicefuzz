/*
 * @file findings.rs
 * @brief What a campaign finds, and what it saves of it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign finds, and what it saves of it.

use splicefuzz_core::Verdict;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::apply_all;
use splicefuzz_engine::{Event, FindingCounts, FindingKind, Origin, campaign};
use splicefuzz_synthetic::{SyntheticTarget, ports};

use crate::support::{MAX_LEN, campaign_ports, crash, executions, havoc, target};

#[test]
fn it_finds_both_bugs_and_the_lineage_rebuilds_the_input() {
    for seed in 0..20 {
        let mut ports = campaign_ports(target());
        campaign(&mut ports, &executions(seed, 5000)).unwrap();
        for kind in [crash(11), crash(6)] {
            assert!(
                ports.findings.saved.iter().any(|found| found.kind == kind),
                "seed {seed} did not find {kind:?}"
            );
        }
        for found in &ports.findings.saved {
            let not_ascii = found.input[0] >= 0x80;
            assert_eq!(found.kind, if not_ascii { crash(11) } else { crash(6) });
            assert!(not_ascii || found.input.windows(2).any(|pair| pair == b"/\0"));

            let Lineage::Derived { parent, ops } = &found.lineage else {
                panic!("no seed satisfies a condition");
            };
            let mut rebuilt = ports.corpus.bytes(*parent).to_vec();
            apply_all(&mut rebuilt, ops, MAX_LEN).unwrap();
            assert_eq!(rebuilt, found.input);
        }
    }
}

#[test]
fn a_finding_has_the_diagnostics_of_its_own_execution() {
    let mut ports = campaign_ports(target());
    campaign(&mut ports, &executions(1, 5000)).unwrap();
    assert!(ports.findings.saved.len() > 2);
    for found in &ports.findings.saved {
        let text = String::from_utf8(found.diagnostics.clone()).unwrap();
        assert!(
            text.starts_with(&format!("call {}: Crashed", found.execution)),
            "{text}"
        );
    }
}

#[test]
fn a_bad_seed_is_a_finding_and_never_a_parent() {
    let target = SyntheticTarget::new()
        .crashes(11, |input| input == b"crash")
        .times_out(|input| input == b"hang");
    let mut ports = ports(target, ["good", "crash", "fine", "hang"], havoc());
    campaign(&mut ports, &executions(3, 1000)).unwrap();

    let seeds: Vec<_> = ports.findings.saved[..2]
        .iter()
        .map(|found| {
            (
                found.kind,
                found.execution,
                &found.input[..],
                &found.lineage,
            )
        })
        .collect();
    let entries = [0, 1, 2, 3].map(EntryId::new);
    // Each one is its own entry, to which nothing was done.
    let unchanged = |parent| Lineage::Derived {
        parent,
        ops: Vec::new(),
    };
    assert_eq!(
        seeds,
        [
            (crash(11), 2, &b"crash"[..], &unchanged(entries[1])),
            (FindingKind::TimedOut, 4, b"hang", &unchanged(entries[3])),
        ]
    );
    let (first, later) = ports.corpus.reads.split_at(4);
    assert_eq!(first, entries);
    assert_eq!(later.len(), 996);
    assert!(later.contains(&entries[0]) && later.contains(&entries[2]));
    assert!(!later.contains(&entries[1]) && !later.contains(&entries[3]));

    let events = &ports.events.events;
    assert!(events.contains(&Event::SeedRun {
        entry: entries[3],
        verdict: Verdict::TimedOut,
        slow: false,
    }));
    assert!(events.contains(&Event::FindingRecorded {
        kind: crash(11),
        execution: 2,
        origin: Origin::Seed { entry: entries[1] },
    }));
}

#[test]
fn equal_seeds_are_one_finding() {
    let target = SyntheticTarget::new().crashes(6, |input| input == b"bad");
    let mut ports = ports(target, ["bad", "good", "bad"], havoc());
    let summary = campaign(&mut ports, &executions(0, 3)).unwrap();
    assert_eq!(ports.findings.saved.len(), 1);
    assert_eq!(summary.findings[&crash(6)].duplicates, 1);
}

#[test]
fn what_is_over_the_limit_is_counted_and_not_saved() {
    let target = SyntheticTarget::new().crashes(11, |input| input != b"seed");
    let mut ports = ports(target, ["seed"], havoc());
    let mut config = executions(5, 2001);
    let summary = campaign(&mut ports, &config).unwrap();
    assert_eq!(ports.findings.saved.len(), 8, "the default");
    let FindingCounts {
        recorded,
        duplicates,
        over_limit,
        known_trace,
    } = summary.findings[&crash(11)];
    assert_eq!((recorded, known_trace), (8, 0));
    assert!(over_limit > 1900, "{over_limit}");
    // The rest were equal to the seed: the mutations undid each other.
    let unchanged = 2000 - (recorded + duplicates + over_limit);
    assert!(unchanged < 40, "{unchanged}");

    ports.findings.saved.clear();
    config.max_findings_per_kind = 3.try_into().unwrap();
    campaign(&mut ports, &config).unwrap();
    assert_eq!(ports.findings.saved.len(), 3);
}
