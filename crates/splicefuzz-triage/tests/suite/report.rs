/*
 * @file report.rs
 * @brief The report of a triage and its page in Markdown.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The report of a triage and its page in Markdown.

use splicefuzz_core::Verdict;
use splicefuzz_triage::{
    CLASS_NOTE, Class, Full, Limits, Origin, SignaturePolicy, TriageLimits, TriageReport, diagnose,
    markdown,
};

use crate::diagnosis::{ASAN, UBSAN, aborted, crashed};
use crate::fixtures;

/// @brief Starts a report with the default limits.
///
/// @return The report.
fn empty() -> TriageReport {
    limited(TriageLimits::default())
}

/// @brief Starts a report.
///
/// @param limits Its limits.
///
/// @return The report.
fn limited(limits: TriageLimits) -> TriageReport {
    TriageReport::new(b"target", SignaturePolicy::default(), limits)
}

/// @brief Writes a read of memory in a function.
///
/// @param function The name of the function.
///
/// @param address The address.
///
/// @return The report.
fn read_in(function: &str, address: &str) -> String {
    format!(
        "==1==ERROR: AddressSanitizer: SEGV on unknown address {address} (pc 0x401000 bp 0x1 sp \
         0x1 T0)\n==1==The signal is caused by a READ memory access.\n    #0 0x1 in {function} \
         /src/a.c:4:8\n"
    )
}

#[test]
fn findings_are_grouped_and_the_worst_group_comes_first() {
    let mut report = empty();
    let silent = |verdict| diagnose(verdict, b"", &Limits::default());
    report.add(b"slow", &silent(Verdict::TimedOut)).unwrap();
    report.add(b"div-1", &aborted(UBSAN)).unwrap();
    report.add(b"kill", &silent(crashed(9))).unwrap();
    report.add(b"uaf", &aborted(ASAN)).unwrap();
    report.add(b"div-2", &aborted(UBSAN)).unwrap();
    let completed = silent(Verdict::Completed { exit_code: 0 });
    report.add(b"fine", &completed).unwrap();

    let groups = report.groups();
    let kinds: Vec<&str> = groups.iter().map(|it| it.signature.kind()).collect();
    assert_eq!(
        kinds,
        [
            "heap-use-after-free write",
            "signal 9",
            "divide-by-zero",
            "timeout"
        ]
    );
    assert_eq!(report.findings(), 5);
    assert_eq!(report.groups_of(Class::Stop), 1);
    assert_eq!(report.groups_of(Class::Undefined), 0);
    assert_eq!(report.not_reproduced()[0].as_bytes(), b"fine");
    assert_eq!(report.target().as_bytes(), b"target");

    let origins: Vec<&str> = groups
        .iter()
        .map(|group| group.worst().unwrap().origin.name())
        .collect();
    assert_eq!(origins, ["asan", "signal", "ubsan", "timeout"]);
    let worst = groups[0].worst().unwrap();
    assert_eq!(worst.origin, Origin::Asan);
    assert_eq!(worst.function.as_ref().unwrap().as_bytes(), b"put");
    assert_eq!(worst.place.as_ref().unwrap().line, 4);
}

#[test]
fn groups_of_a_class_are_ordered_by_size_and_not_by_arrival() {
    let texts = [
        read_in("a", "0x9000"),
        read_in("b", "0x9000"),
        read_in("c", "0x9000"),
    ];
    let add = |order: &[usize]| {
        let mut report = empty();
        for at in order {
            report.add(b"x", &aborted(&texts[*at])).unwrap();
        }
        let groups = report.groups();
        groups
            .iter()
            .map(|group| group.signature.frames()[0].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(add(&[0, 1, 1, 2])[0], "b");
    assert_eq!(add(&[0, 1, 1, 2]), add(&[2, 1, 0, 1]));
}

#[test]
fn a_group_is_as_bad_as_its_worst_finding() {
    let mut report = empty();
    report.add(b"null", &aborted(read_in("f", "0x0"))).unwrap();
    report
        .add(b"wild", &aborted(read_in("f", "0x9000")))
        .unwrap();
    report.add(b"null", &aborted(read_in("f", "0x8"))).unwrap();
    let groups = report.groups();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].class(), Class::InvalidRead);
    assert_eq!(groups[0].worst().unwrap().name.as_bytes(), b"wild");
}

#[test]
fn limits_are_decided_before_and_nothing_is_lost_in_silence() {
    let mut report = limited(TriageLimits {
        max_findings: 4,
        max_groups: 1,
        max_name_len: 3,
    });
    report.add(b"first", &aborted(ASAN)).unwrap();
    report.add(b"second", &aborted(UBSAN)).unwrap();
    report.add(b"third", &aborted(ASAN)).unwrap();
    let completed = diagnose(Verdict::Completed { exit_code: 0 }, b"", &Limits::default());
    report.add(b"fourth", &completed).unwrap();
    let before = report.clone();
    let full = report.add(b"fifth", &aborted(ASAN)).unwrap_err();
    assert_eq!(full, Full { max_findings: 4 });
    assert_eq!(full.to_string(), "a report holds at most 4 findings");
    assert_eq!(report, before);

    assert_eq!(report.groups().len(), 1);
    assert_eq!(report.groups()[0].findings.len(), 2);
    assert_eq!(report.ungrouped().len(), 1);
    assert_eq!(report.findings(), 3);
    let shown = report.ungrouped()[0].name.to_string();
    assert_eq!(shown, r"sec\[3 bytes omitted]");
    let place = report.groups()[0].worst().unwrap().place.clone().unwrap();
    assert_eq!(place.file.to_string(), r"/sr\[5 bytes omitted]");
    let page = markdown(&report);
    assert!(page.contains("## Findings without a group"));
    assert!(page.contains(r"- `sec\[3 bytes omitted]`: divide-by-zero, stop"));
    assert!(page.contains("## Inputs that did not reproduce"));
}

#[test]
fn a_finding_takes_the_place_of_the_sentence_if_no_frame_has_one() {
    let mut report = empty();
    let line = "/src/a.c:2:3: runtime error: division by zero\n";
    report.add(b"x", &aborted(line)).unwrap();
    let finding = report.groups()[0].worst().unwrap().clone();
    assert_eq!(finding.place.unwrap().file.as_bytes(), b"/src/a.c");
    assert_eq!(finding.function, None);
}

#[test]
fn the_page() {
    let mut report = empty();
    report.add(b"uaf", &aborted(ASAN)).unwrap();
    let page = markdown(&report);
    let signature = report.groups()[0].signature.to_string();
    let expected = format!(
        "# Triage of `target`\n\n\
         | | |\n| --- | ---: |\n| Findings | 1 |\n| Groups | 1 |\n\
         | Groups of class memory-corruption | 1 |\n| Findings without a group | 0 |\n\
         | Inputs that did not reproduce | 0 |\n\n{CLASS_NOTE}\n\n\
         A group has the findings with the same signature (`3-functions`), which are probably one \
         bug. The kinds, the names and the places are what the target wrote.\n\n\
         | Signature | Class | Kind | CWE | Function | Findings |\n\
         | --- | --- | --- | --- | --- | ---: |\n\
         | [`{signature}`](#{signature}) | memory-corruption | `heap-use-after-free write` | \
         [CWE-416](https://cwe.mitre.org/data/definitions/416.html) | `put` | 1 |\n\n\
         ## {signature}\n\n- Kind: `heap-use-after-free write`\n- Reported by: asan\n\
         - Class: memory-corruption (heuristic)\n\
         - CWE: [CWE-416](https://cwe.mitre.org/data/definitions/416.html)\n\
         - Place: `/src/a.c:4:8`\n- Frames of the signature: `put`\n- Findings: 1\n\n- `uaf`\n"
    );
    assert_eq!(page, expected);
    assert!(markdown(&empty()).ends_with("wrote.\n"));
}

#[test]
fn a_long_list_is_cut_and_says_so() {
    let mut report = empty();
    for at in 0..25 {
        report
            .add(format!("id-{at}").as_bytes(), &aborted(UBSAN))
            .unwrap();
    }
    let page = markdown(&report);
    assert!(page.contains("- `id-19`\n- and 5 more\n"));
    assert!(!page.contains("id-20"));
}

/// @brief Checks that a page has no markup of a target.
///
/// @param page The page.
fn check_page(page: &str) {
    assert!(
        page.bytes()
            .all(|byte| byte == b'\n' || (0x20..=0x7e).contains(&byte))
    );
    for line in page.lines() {
        // Outside the code spans there is only text of this crate.
        assert_eq!(line.matches('`').count() % 2, 0, "{line}");
        let outside: String = line.split('`').step_by(2).collect();
        for word in ["<", "!", "evil", "javascript"] {
            assert!(!outside.contains(word), "{line}");
        }
        if line.starts_with("| [") {
            assert_eq!(line.matches('|').count(), 7, "{line}");
        }
    }
}

#[test]
fn text_of_the_target_is_never_markup() {
    let evil = "`|</code><script>evil()</script>![evil](javascript:evil)\u{1b}[2J| evil |``";
    let text = format!(
        "==1==ERROR: AddressSanitizer: evil`|<b> on address 0x9000\n    #0 0x1 in {evil} \
         /{evil}.c:4:8\n    #1 0x2  ({evil}+0x5)\n"
    );
    let mut report = TriageReport::new(
        evil.as_bytes(),
        SignaturePolicy::default(),
        TriageLimits::default(),
    );
    report.add(evil.as_bytes(), &aborted(&text)).unwrap();
    report.add(b"a\n# evil\n", &aborted(&text)).unwrap();
    report.add(b"", &aborted(&text)).unwrap();
    report.add(b"  ", &aborted(&text)).unwrap();
    let completed = diagnose(Verdict::Completed { exit_code: 0 }, b"", &Limits::default());
    report.add(evil.as_bytes(), &completed).unwrap();
    let page = markdown(&report);
    check_page(&page);
    assert!(page.contains("\\x60\\x7c"));
    assert!(page.contains("- (empty)\n"));
    assert!(page.contains("`a\\x0a# evil\\x0a`"));
}

#[test]
fn every_fixture_gives_a_page() {
    let mut report = empty();
    for name in fixtures::names() {
        report
            .add(name.as_bytes(), &aborted(fixtures::read(&name)))
            .unwrap();
    }
    let page = markdown(&report);
    check_page(&page);
    assert_eq!(page, markdown(&report));
}
