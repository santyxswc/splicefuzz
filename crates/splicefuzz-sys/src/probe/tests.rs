/*
 * @file tests.rs
 * @brief Tests of how the answers of the kernel are read.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of how the answers of the kernel are read.

use super::*;

#[test]
fn a_core_pattern_is_a_program_a_file_or_nothing() {
    let cases: [(&[u8], CorePattern); 5] = [
        (b"|/bin/dump %P\n", CorePattern::Pipe("/bin/dump %P".into())),
        (b"|\n", CorePattern::Pipe("".into())),
        (b"/var/core.%p\n", CorePattern::File("/var/core.%p".into())),
        (b"\n", CorePattern::Empty),
        (b"", CorePattern::Empty),
    ];
    for (bytes, expected) in cases {
        assert_eq!(parse_core_pattern(bytes), expected);
    }
}

#[test]
fn only_a_missing_file_is_a_missing_value() {
    assert_eq!(
        optional(Ok("powersave\n".to_owned())).unwrap().as_deref(),
        Some("powersave")
    );
    let missing = io::Error::from(io::ErrorKind::NotFound);
    assert_eq!(optional(Err(missing)).unwrap(), None);
    let refused = io::Error::from(io::ErrorKind::PermissionDenied);
    assert!(optional(Err(refused)).is_err());
}

#[test]
fn a_kernel_without_landlock_is_told_from_a_refusal() {
    let answer = |errno: Errno| landlock_version(Err(errno.into()));
    assert_eq!(landlock_version(Ok(4)).unwrap(), Some(4));
    assert_eq!(answer(Errno::NOSYS).unwrap(), None);
    assert_eq!(answer(Errno::OPNOTSUPP).unwrap(), None);
    assert!(answer(Errno::PERM).is_err());
}
