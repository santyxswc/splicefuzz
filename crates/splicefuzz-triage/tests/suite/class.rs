/*
 * @file class.rs
 * @brief The class and the weaknesses of every kind of error.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The class and the weaknesses of every kind of error.

use splicefuzz_core::Verdict;
use splicefuzz_triage::{CLASS_NOTE, Class, Limits, assess, diagnose};

use crate::diagnosis::{aborted, crashed};
use crate::{fixtures, ubsan};

/// @brief Assesses a report.
///
/// @param text The text of a run that ended with SIGABRT.
///
/// @return The name of the class and the numbers of the weaknesses.
fn of(text: impl AsRef<[u8]>) -> (Class, Vec<u16>) {
    let diagnosis = aborted(text);
    let assessment = assess(diagnosis.cause().unwrap());
    let cwes = assessment.cwes.iter().map(|cwe| cwe.number()).collect();
    (assessment.class, cwes)
}

#[test]
fn the_kinds_of_asan() {
    use Class::{Corruption, InvalidRead, Stop, Undefined, Unknown};
    let table: &[(&str, &str, Class, &[u16])] = &[
        ("heap-buffer-overflow", "WRITE", Corruption, &[122, 787]),
        ("heap-buffer-overflow", "READ", InvalidRead, &[125]),
        ("heap-buffer-overflow", "", Unknown, &[]),
        ("stack-buffer-overflow", "WRITE", Corruption, &[121, 787]),
        ("stack-buffer-overflow", "READ", InvalidRead, &[125]),
        (
            "dynamic-stack-buffer-overflow",
            "WRITE",
            Corruption,
            &[121, 787],
        ),
        ("stack-buffer-underflow", "WRITE", Corruption, &[124, 787]),
        ("stack-buffer-underflow", "READ", InvalidRead, &[127, 125]),
        ("global-buffer-overflow", "WRITE", Corruption, &[787]),
        ("container-overflow", "READ", InvalidRead, &[125]),
        ("intra-object-overflow", "WRITE", Corruption, &[787]),
        ("use-after-poison", "WRITE", Corruption, &[]),
        ("use-after-poison", "READ", InvalidRead, &[]),
        ("heap-use-after-free", "READ", Corruption, &[416]),
        ("stack-use-after-return", "READ", Corruption, &[562]),
        ("stack-use-after-scope", "READ", Corruption, &[825]),
        ("initialization-order-fiasco", "READ", Undefined, &[]),
        ("unknown-crash", "READ", InvalidRead, &[]),
        ("something-new", "WRITE", Unknown, &[]),
        ("strcpy-param-overlap", "", Undefined, &[475]),
        ("ILL", "", Stop, &[]),
        ("TRAP", "", Stop, &[]),
        ("BUS", "WRITE", Unknown, &[]),
    ];
    for (kind, access, class, cwes) in table {
        let access = if access.is_empty() {
            String::new()
        } else {
            format!("{access} of size 1 at 0x000000009000 thread T0\n")
        };
        let text = format!(
            "==1==ERROR: AddressSanitizer: {kind} on address 0x000000009000 at pc 0x000000001234 \
             bp 0x1 sp 0x1\n{access}"
        );
        assert_eq!(of(&text), (*class, cwes.to_vec()), "{text}");
    }
}

#[test]
fn the_reports_of_the_fixtures() {
    use Class::{Corruption, Stop, Undefined};
    let table: &[(&str, Class, &[u16])] = &[
        ("double-free.symbolized", Corruption, &[415]),
        ("bad-free.symbolized", Corruption, &[590]),
        ("negative-size-param.symbolized", Corruption, &[195]),
        ("alloc-dealloc-mismatch.symbolized", Undefined, &[762]),
        ("memcpy-param-overlap.symbolized", Undefined, &[475]),
        ("strcpy-param-overlap.symbolized", Undefined, &[475]),
        ("new-delete-type-mismatch.symbolized", Undefined, &[]),
        ("odr-violation.symbolized", Undefined, &[]),
        ("allocation-size-too-big.symbolized", Stop, &[789]),
        ("calloc-overflow.symbolized", Stop, &[190]),
        ("stack-overflow.symbolized", Stop, &[674]),
        ("fpe.symbolized", Stop, &[369]),
        ("abrt.symbolized", Stop, &[]),
        ("segv-null-write.symbolized", Stop, &[476]),
        ("segv-null-call.symbolized", Stop, &[476]),
        ("segv-high-address.symbolized", Corruption, &[]),
    ];
    for (name, class, cwes) in table {
        assert_eq!(of(fixtures::read(name)), (*class, cwes.to_vec()), "{name}");
    }
    let table: &[(&str, Class, &[u16])] = &[
        ("signed-add.symbolized", Undefined, &[190]),
        ("unsigned-overflow.symbolized", Undefined, &[190]),
        ("division-by-zero.symbolized", Stop, &[369]),
        ("null-load.symbolized", Stop, &[476]),
        ("shift-base.symbolized", Undefined, &[1335]),
        ("shift-exponent.symbolized", Undefined, &[1335]),
        ("float-cast.symbolized", Undefined, &[681]),
        ("implicit-conversion.symbolized", Undefined, &[681]),
        ("pointer-overflow.symbolized", Undefined, &[823]),
        ("index.symbolized", Corruption, &[129]),
        ("vptr.symbolized", Corruption, &[843]),
        ("cfi.symbolized", Corruption, &[]),
        ("misaligned.symbolized", Undefined, &[]),
        ("unreachable.symbolized", Undefined, &[]),
        ("segv.symbolized", Stop, &[476]),
        ("sigfpe.symbolized", Stop, &[369]),
        ("stack-overflow.symbolized", Stop, &[674]),
    ];
    for (name, class, cwes) in table {
        assert_eq!(of(ubsan::read(name)), (*class, cwes.to_vec()), "{name}");
    }
}

#[test]
fn an_object_that_is_too_small_depends_on_the_direction() {
    let with = |what: &str| {
        of(format!(
            "a.c:1:2: runtime error: {what} address 0x000000009000 with insufficient space for \
             an object of type 'int'\n"
        ))
    };
    assert_eq!(with("store to"), (Class::Corruption, vec![787]));
    assert_eq!(with("load of"), (Class::InvalidRead, vec![125]));
    assert_eq!(with("member access within"), (Class::Unknown, vec![]));
}

#[test]
fn the_address_tells_a_null_pointer_from_a_wild_one() {
    let segv = |address: &str, pc: &str, access: &str| {
        of(format!(
            "==1==ERROR: AddressSanitizer: SEGV on unknown address {address} (pc {pc} bp 0x1 sp \
             0x1 T0)\n==1==The signal is caused by a {access} memory access.\n"
        ))
        .0
    };
    let pc = "0x000000401000";
    assert_eq!(segv("0x000000000fff", pc, "WRITE"), Class::Stop);
    // A field of a large object behind a null pointer is not told apart from others.
    assert_eq!(segv("0x000000001000", pc, "WRITE"), Class::Corruption);
    assert_eq!(segv("0x000000001000", pc, "READ"), Class::InvalidRead);
    assert_eq!(segv("0x000000001000", pc, "UNKNOWN"), Class::Unknown);
    assert_eq!(
        segv("0x000041414141", "0x000041414141", "READ"),
        Class::Corruption
    );
    assert_eq!(
        segv("0x000000000000", "0x000000000000", "READ"),
        Class::Stop
    );
}

#[test]
fn an_exhausted_stack_without_recursion_has_no_weakness() {
    let text = "==1==ERROR: AddressSanitizer: stack-overflow on address 0x9000 (pc 0x1 bp 0x1 sp \
                0x1 T0)\n    #0 0x1 in big /a.c:1\n    #1 0x2 in main /a.c:2\n";
    assert_eq!(of(text), (Class::Stop, vec![]));
}

#[test]
fn without_a_report() {
    let limits = Limits::default();
    for (signal, class, cwes) in [
        (4, Class::Stop, vec![]),
        (6, Class::Stop, vec![]),
        (8, Class::Stop, vec![369]),
        (7, Class::Unknown, vec![]),
        (9, Class::Unknown, vec![]),
        (11, Class::Unknown, vec![]),
    ] {
        let diagnosis = diagnose(crashed(signal), b"", &limits);
        let assessment = assess(diagnosis.cause().unwrap());
        let found: Vec<u16> = assessment.cwes.iter().map(|cwe| cwe.number()).collect();
        assert_eq!((assessment.class, found), (class, cwes), "{signal}");
    }
    let diagnosis = diagnose(Verdict::TimedOut, b"", &limits);
    assert_eq!(assess(diagnosis.cause().unwrap()).class, Class::Hang);
}

#[test]
fn the_classes_are_ordered_and_say_that_they_are_a_heuristic() {
    assert!(Class::ALL.is_sorted_by(|a, b| a > b));
    let names: Vec<&str> = Class::ALL.iter().map(|class| class.name()).collect();
    assert_eq!(
        names,
        [
            "memory-corruption",
            "invalid-read",
            "unknown",
            "undefined-behavior",
            "stop",
            "hang"
        ]
    );
    assert!(CLASS_NOTE.contains("heuristic"));
}
