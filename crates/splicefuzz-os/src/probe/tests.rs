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

#[test]
fn a_container_is_guessed_from_the_files_of_its_engine() {
    let root = std::env::temp_dir().join(format!("container-{}", std::process::id()));
    std::fs::create_dir_all(root.join("run")).unwrap();
    assert_eq!(container_sign_below(&root), None);
    std::fs::write(root.join("run/.containerenv"), "").unwrap();
    assert_eq!(container_sign_below(&root), Some("/run/.containerenv"));
    std::fs::write(root.join(".dockerenv"), "").unwrap();
    assert_eq!(container_sign_below(&root), Some("/.dockerenv"));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_setting_that_denies_namespaces_is_found_and_said_with_the_value_that_opens_it() {
    let root = std::env::temp_dir().join(format!("settings-{}", std::process::id()));
    for directory in ["kernel", "user"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    assert_eq!(namespace_lock_below(&root), None);
    // From the last one to the first: each one is said before the ones after it.
    for (lock, file, closed, open) in [
        (NamespaceLock::Maximum, "user/max_user_namespaces", "0", "7"),
        (
            NamespaceLock::Privileged,
            "kernel/unprivileged_userns_clone",
            "0",
            "1",
        ),
        (
            NamespaceLock::AppArmor,
            "kernel/apparmor_restrict_unprivileged_userns",
            "1",
            "0",
        ),
    ] {
        let before = namespace_lock_below(&root);
        std::fs::write(root.join(file), format!("{open}\n")).unwrap();
        assert_eq!(namespace_lock_below(&root), before, "{file}");
        std::fs::write(root.join(file), format!("{closed}\n")).unwrap();
        assert_eq!(namespace_lock_below(&root), Some(lock), "{file}");
        let (name, _) = lock.opened_by().split_once('=').unwrap();
        assert_eq!(name.replace('.', "/"), file);
    }
    std::fs::remove_dir_all(root).unwrap();
}
