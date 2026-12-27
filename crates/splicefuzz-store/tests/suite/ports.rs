/*
 * @file ports.rs
 * @brief The store does what the ports of the engine say, and holds a whole campaign.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The store does what the ports of the engine say, and holds a whole campaign.

use std::fs;
use std::path::{Path, PathBuf};

use splicefuzz_contract::ports::{self as contract, Inspect, Seen};
use splicefuzz_core::Signal;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_engine::{
    Budget, CampaignConfig, Configured, Corpus as _, CoverageFeedback, Executor as _, Finding,
    FindingKind, FindingSink, Ports, Random, Summary, campaign,
};
use splicefuzz_mutators::{Havoc, HavocConfig};
use splicefuzz_store::{Campaign, OutputDirectory, SavedInput, Seed, StoreError, StoreLimits};
use splicefuzz_synthetic::{ManualClock, Recorder, StopFlag, SyntheticTarget};

use crate::support::{Temporary, seed, tree};

/// @brief Names seeds by their position.
///
/// @param entries The bytes of each one.
///
/// @return The seeds, in the same order.
fn seeds(entries: &[&[u8]]) -> Vec<Seed> {
    entries
        .iter()
        .zip(0..)
        .map(|(bytes, number)| seed(format!("{number:03}").as_bytes(), bytes))
        .collect()
}

/// @brief Lists the inputs of a directory of the layout.
///
/// @param out The output directory.
///
/// @param folder The directory in it.
///
/// @return The inputs in the order of their numbers, without files that are not
/// inputs.
fn inputs(out: &Path, folder: &str) -> Vec<SavedInput> {
    let mut found: Vec<_> = fs::read_dir(out.join(folder))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter_map(|path| OutputDirectory::resolve(&path, StoreLimits::default()).ok())
        .map(|(_, input)| input)
        .collect();
    found.sort_by_key(|input| input.number());
    found
}

/// @brief A campaign, and where it is.
struct OnDisk {
    /// @brief The campaign.
    campaign: Campaign,
    /// @brief The output directory.
    out: PathBuf,
}

impl FindingSink for OnDisk {
    type Error = StoreError;

    /// @brief Gives the finding to the campaign.
    ///
    /// @param finding The finding.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The error of the campaign.
    fn record(&mut self, finding: &Finding<'_>) -> Result<(), StoreError> {
        self.campaign.record(finding)
    }
}

impl Inspect for OnDisk {
    /// @brief Reads the findings from the disk, as another process would.
    ///
    /// @return The crashes, the hangs, and what was not reproduced.
    fn seen(&self) -> Vec<Seen> {
        let output = OutputDirectory::open(&self.out, StoreLimits::default()).unwrap();
        let read = |saved| {
            let mut input = Vec::new();
            output.input(saved, &mut input).unwrap();
            Seen {
                kind: match saved {
                    SavedInput::Crash { signal, .. } => FindingKind::Crashed { signal },
                    SavedInput::NotReproduced { signal, .. } => {
                        FindingKind::NotReproduced { signal }
                    }
                    _ => FindingKind::TimedOut,
                },
                input,
                lineage: output.lineage(saved).unwrap(),
                diagnostics: output.diagnostics(saved).unwrap(),
                earlier: output.earlier(saved).unwrap(),
            }
        };
        ["crashes", "hangs", "not-reproduced"]
            .into_iter()
            .flat_map(|folder| inputs(&self.out, folder))
            .map(read)
            .collect()
    }

    /// @brief Takes the name of the next lineage record of the kind.
    ///
    /// @param kind The kind.
    fn break_next(&mut self, kind: FindingKind) {
        let folder = match kind {
            FindingKind::Crashed { .. } => "crashes",
            FindingKind::TimedOut => "hangs",
            FindingKind::NotReproduced { .. } => "not-reproduced",
        };
        let next = inputs(&self.out, folder).len();
        let record = format!("splicefuzz/lineage/{folder}/{next:06}");
        fs::write(self.out.join(record), "not ours").unwrap();
    }
}

#[test]
fn the_queue_passes() {
    let root = Temporary::new("ports-queue");
    let mut count = 0;
    contract::corpus(|entries| {
        count += 1;
        let out = root.path(&count.to_string());
        Campaign::create(&out, seeds(entries), StoreLimits::default())
            .unwrap()
            .queue()
    });
}

#[test]
fn the_findings_on_disk_pass() {
    let root = Temporary::new("ports-findings");
    let mut count = 0;
    contract::findings(|| {
        count += 1;
        let out = root.path(&count.to_string());
        let seeds = seeds(&[b"a", b""]);
        let campaign = Campaign::create(&out, seeds, StoreLimits::default()).unwrap();
        OnDisk { campaign, out }
    });
}

#[test]
fn an_entry_that_does_not_exist_is_an_error() {
    let root = Temporary::new("ports-entry");
    let seeds = seeds(&[b"a"]);
    let campaign = Campaign::create(&root.path("out"), seeds, StoreLimits::default()).unwrap();
    let mut input = Vec::new();
    let error = campaign.queue().read(EntryId::new(1), &mut input);
    let error = error.unwrap_err();
    assert!(matches!(error, StoreError::UnknownEntry { .. }));
    assert_eq!(error.to_string(), "the queue has no entry 1");
    assert_eq!(input, b"");
}

/// @brief Runs a campaign of the engine over the store.
///
/// @param out The output directory.
///
/// @param target The target, which crashes, times out, or has coverage.
///
/// @return What it did, and the store.
fn fuzz(out: &Path, target: SyntheticTarget) -> (Summary, Campaign) {
    const MAX_LEN: u32 = 64;
    let config = CampaignConfig::new(7, Budget::Executions(20_000));
    let limits = StoreLimits {
        max_input_len: MAX_LEN,
        ..StoreLimits::default()
    };
    // The third seed is a finding itself.
    let seeds = seeds(&[b"GET /", b"key=value", b"\xffbad"]);
    let store = Campaign::create(out, seeds, limits).unwrap();
    let mut ports = Ports {
        feedback: CoverageFeedback::new(target.map_len()),
        executor: target
            .crashes(11, |input| input.first().is_some_and(|byte| *byte >= 0x80))
            .crashes(6, |input| input.windows(2).any(|pair| pair == b"/\0"))
            .times_out(|input| input.len() > 50),
        corpus: store.queue(),
        findings: store,
        scheduler: Configured::new(&config),
        stages: Random::new(Havoc::new(HavocConfig {
            max_len: MAX_LEN,
            ..HavocConfig::default()
        })),
        events: Recorder::default(),
        clock: ManualClock::default(),
        stop: StopFlag::default(),
    };
    let summary = campaign(&mut ports, &config).unwrap();
    (summary, ports.findings)
}

#[test]
fn a_whole_campaign_is_rebuilt_from_its_seeds_and_repeats_on_disk() {
    let root = Temporary::new("ports-campaign");
    let out = root.path("one");
    let (summary, store) = fuzz(&out, SyntheticTarget::new());

    let findings: Vec<_> = ["crashes", "hangs"]
        .into_iter()
        .flat_map(|folder| inputs(&out, folder))
        .collect();
    let recorded: u64 = summary
        .findings
        .values()
        .map(|counts| counts.recorded)
        .sum();
    assert_eq!(u64::try_from(findings.len()).unwrap(), recorded);
    assert_eq!(summary.findings.len(), 3, "both crashes and the timeout");
    for finding in &findings {
        let rebuilt = store.output().rebuild(*finding).unwrap();
        assert_eq!(
            rebuilt.bytes,
            fs::read(out.join(finding.to_string())).unwrap()
        );
        assert_eq!(rebuilt.chain.len(), 2);
    }
    // The first finding is the seed that crashes.
    let signal = Signal::new(11).unwrap();
    assert_eq!(findings[0], SavedInput::Crash { number: 0, signal });
    let lineage = Lineage::Derived {
        parent: EntryId::new(2),
        ops: vec![],
    };
    assert_eq!(store.output().lineage(findings[0]).unwrap(), lineage);

    let again = root.path("two");
    let (repeated, _) = fuzz(&again, SyntheticTarget::new());
    assert_eq!(repeated, summary);
    let [first, second] = [&out, &again].map(|out| {
        let mut tree = tree(out);
        tree.retain(|path, _| !path.starts_with("splicefuzz/diagnostics"));
        tree
    });
    assert_eq!(first, second);
}

#[test]
fn a_campaign_with_coverage_leaves_a_queue_that_is_rebuilt_from_its_seeds() {
    let root = Temporary::new("ports-coverage");
    let target = || {
        SyntheticTarget::new()
            .loops(b'=')
            .loops(b'e')
            .loops(b'/')
            .flickers(2)
    };
    let out = root.path("one");
    let (summary, store) = fuzz(&out, target());
    let entries = inputs(&out, "queue");
    let coverage = summary.coverage.unwrap();
    assert_eq!(u32::try_from(entries.len()), Ok(coverage.entries));
    assert!(entries.len() > 3 + 5, "{}", entries.len());

    let mut longest = 0;
    let findings = ["crashes", "hangs"].map(|folder| inputs(&out, folder));
    for input in entries.iter().chain(findings.iter().flatten()) {
        let rebuilt = store.output().rebuild(*input).unwrap();
        let stored = fs::read(out.join(input.to_string())).unwrap();
        assert_eq!(rebuilt.bytes, stored);
        let SavedInput::Queue(first) = rebuilt.chain[0].input else {
            panic!("the first step is an entry");
        };
        assert!(first.number() < 3, "the chain ends in a seed");
        longest = longest.max(rebuilt.chain.len());
    }
    assert!(longest > 3, "{longest}");

    let again = root.path("two");
    let (repeated, _) = fuzz(&again, target());
    assert_eq!(repeated, summary);
    let [first, second] = [&out, &again].map(|out| {
        let mut tree = tree(out);
        tree.retain(|path, _| !path.starts_with("splicefuzz/diagnostics"));
        tree
    });
    assert_eq!(first, second);
}
