/*
 * @file tests.rs
 * @brief Tests of how each fact about the host is judged.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of how each fact about the host is judged.

use std::ffi::OsString;

use super::*;

/// @brief An error of the system.
fn refused<T>() -> io::Result<T> {
    Err(io::ErrorKind::PermissionDenied.into())
}

/// @brief A machine about which nothing is known.
const fn host() -> Host {
    Host {
        lock: None,
        is_container: false,
        landlock: Ok(None),
    }
}

#[test]
fn a_kernel_is_compared_by_number_and_not_as_text() {
    for (release, status) in [
        ("5.11.0", Status::Ok),
        ("7.3.9-arch1-1", Status::Ok),
        ("10.0", Status::Ok),
        ("5.9.16-generic", Status::Missing),
        ("4.19.0", Status::Missing),
        ("next", Status::Unknown),
        ("6", Status::Unknown),
        ("99999999999.1", Status::Unknown),
    ] {
        let check = kernel(Ok(release.to_owned()));
        assert_eq!(check.status, status, "{release}");
        assert_eq!(check.value, release);
    }
}

#[test]
fn a_fact_that_cannot_be_found_out_is_unknown_with_its_reason() {
    for check in [
        kernel(refused()),
        cpus(refused()),
        cpu_governor(refused()),
        core_pattern(refused(), false),
        memory_cgroup(refused()),
    ] {
        assert_eq!(check.status, Status::Unknown, "{}", check.name);
        assert_eq!(check.value, "permission denied", "{}", check.name);
    }
}

#[test]
fn one_processor_is_enough_for_a_campaign_too() {
    let check = cpus(Ok(1));
    assert_eq!(check.status, Status::Ok);
    assert!(check.note.contains("one target at a time"), "{check:?}");
}

#[test]
fn a_container_is_only_ever_a_guess() {
    let check = container(Some("/.dockerenv"));
    assert_eq!(check.value, "probably: /.dockerenv exists");
    assert!(container(None).value.starts_with("probably not"));
    assert!(check.note.contains("guess"));
}

#[test]
fn a_governor_that_changes_the_frequency_is_a_warning() {
    let judge = |governor: &str| cpu_governor(Ok(Some(governor.to_owned()))).status;
    assert_eq!(judge("performance"), Status::Ok);
    assert_eq!(judge("powersave"), Status::Warning);
    assert_eq!(cpu_governor(Ok(None)).status, Status::Unknown);
}

#[test]
fn what_running_a_target_needs_says_so_when_it_is_missing() {
    for judge in [pidfd, child_subreaper] {
        assert_eq!(judge(true).status, Status::Ok);
        let check = judge(false);
        assert_eq!(check.status, Status::Missing);
        assert!(check.note.contains("no target can be run"));
    }
}

#[test]
fn dumps_to_a_program_cannot_be_suppressed_with_a_hard_limit_of_zero() {
    let pipe = || Ok(CorePattern::Pipe("/bin/dump %P".into()));
    let check = core_pattern(pipe(), false);
    assert_eq!(check.status, Status::Ok);
    assert_eq!(check.value, "|/bin/dump %P");
    assert!(check.note.contains("limits the dump to 1 byte"));

    let check = core_pattern(pipe(), true);
    assert_eq!(check.status, Status::Warning);
    assert!(check.note.contains("cannot suppress"));
    assert!(
        check
            .note
            .contains("Start it with a hard limit that is not 0")
    );

    // Without a program, the limit of 0 does what it says.
    for pattern in [CorePattern::File("core.%p".into()), CorePattern::Empty] {
        assert_eq!(core_pattern(Ok(pattern), true).status, Status::Ok);
    }
}

#[test]
fn a_layer_that_nobody_tried_is_unknown() {
    let nobody = layers(&Err("why".to_owned()), &host());
    assert!(nobody.iter().all(|check| check.status == Status::Unknown));
    assert!(nobody.iter().all(|check| check.value == "why"));
    // This program is no launcher, and answers something else.
    let report = doctor(Some(Path::new("/bin/true")));
    let user = report
        .checks
        .iter()
        .find(|check| check.name == "namespace_user");
    assert_eq!(user.unwrap().status, Status::Unknown);
}

#[test]
fn a_part_that_this_version_lacks_is_never_said_to_be_in_use() {
    let checks = [
        memory_cgroup(Ok(MemoryControl::Delegated)),
        memory_cgroup(Ok(MemoryControl::NotDelegated)),
        memory_cgroup(Ok(MemoryControl::NoCgroup2)),
    ];
    let expected = [
        (Status::Ok, "delegated to this process"),
        (Status::Missing, "not delegated to this process"),
        (Status::Missing, "no control groups of version 2"),
    ];
    for (check, (status, value)) in checks.iter().zip(expected) {
        assert_eq!((check.status, &*check.value), (status, value));
        assert!(check.note.ends_with(NOT_USED), "{}", check.note);
    }
}

#[test]
fn a_value_of_the_host_is_escaped_and_cut() {
    let hostile = OsString::from(format!("\x1b[2J{}", "x".repeat(1000)));
    for check in [
        symbolizer(Some(hostile.clone().into())),
        core_pattern(Ok(CorePattern::File(hostile)), false),
    ] {
        assert!(check.value.starts_with(r"\x1b[2Jx"), "{}", check.value);
        assert!(
            check.value.ends_with(r"\[704 bytes omitted]"),
            "{}",
            check.value
        );
    }
    assert_eq!(symbolizer(None).status, Status::Missing);
}

#[test]
fn a_limit_is_its_default_or_the_lower_one_of_this_process() {
    for hard in [None, Some(FILE_SIZE), Some(u64::MAX)] {
        let check = file_size_limit(hard);
        assert_eq!((check.status, check.value.as_str()), (Status::Ok, "1GiB"));
        assert!(check.note.contains("`--file-size-limit` changes it."));
    }
    let check = memory_limit(None);
    assert_eq!((check.status, check.value.as_str()), (Status::Ok, "2GiB"));
    let check = memory_limit(Some(MEMORY - 1));
    assert_eq!(check.status, Status::Warning);
    assert_eq!(check.value, "2147483647");
    assert!(
        check
            .note
            .ends_with("The default is 2GiB, and the hard limit of this process is lower.")
    );
}

#[test]
fn an_engine_without_a_trial_is_unknown() {
    let check = engine(&Err("no launcher".to_owned()));
    assert_eq!(check.status, Status::Unknown);
    assert_eq!(check.value, "no launcher");
}

#[test]
fn every_fact_has_its_own_name() {
    let names: Vec<&str> = doctor(None).checks.iter().map(|check| check.name).collect();
    assert_eq!(
        names,
        [
            "kernel",
            "container",
            "cpus",
            "cpu_governor",
            "pidfd",
            "child_subreaper",
            "core_pattern",
            "file_size_limit",
            "memory_limit",
            "namespace_user",
            "namespace_user_pid",
            "namespace_user_net",
            "namespace_user_mount",
            "namespace_proc",
            "process_limit",
            "namespace_user_ipc",
            "landlock",
            "engine_confinement",
            "resume",
            "memory_cgroup",
            "clang",
            "coverage_options",
            "asan_runtime",
            "ubsan_runtime",
            "llvm_symbolizer",
        ]
    );
}

#[test]
fn every_reason_for_a_missing_namespace_has_its_own_advice() {
    assert_eq!(remedy(Layer::User, true, &host()), "");
    for lock in NamespaceLock::ALL {
        let locked = Host {
            lock: Some(lock),
            ..host()
        };
        let advice = remedy(Layer::User, true, &locked);
        let command = format!("`sudo sysctl -w {}`", lock.opened_by());
        assert!(advice.contains(&command), "{advice}");
        assert!(!advice.contains("container"), "{advice}");
        // Both can be true, as on a runner of Ubuntu.
        let both = Host {
            is_container: true,
            ..locked
        };
        let both = remedy(Layer::User, true, &both);
        assert!(both.starts_with(&advice) && both.contains("seccomp"));
    }
    // The others are missing because the first one is, and only then.
    let container = Host {
        is_container: true,
        ..host()
    };
    for layer in Layer::ALL {
        if matches!(layer, Layer::User | Layer::Landlock) {
            continue;
        }
        let advice = remedy(layer, true, &container);
        assert_eq!(advice, "It needs `namespace_user`.");
        let advice = remedy(layer, false, &container);
        assert_eq!(advice.contains("systempaths"), layer == Layer::Proc);
        assert_eq!(remedy(layer, false, &host()), "");
    }
}

#[test]
fn a_kernel_without_landlock_an_old_one_and_a_refusal_are_told_apart() {
    for (landlock, part) in [
        (
            Ok(Some(2)),
            "This kernel has ABI 2, and it needs 3: Linux 6.2",
        ),
        (Ok(None), "`lsm=`"),
        (Err(()), "Docker allows it since 20.10.18"),
    ] {
        let host = Host { landlock, ..host() };
        let advice = remedy(Layer::Landlock, true, &host);
        assert!(advice.contains(part), "{advice}");
    }
}

#[test]
fn what_an_old_landlock_leaves_open_comes_with_the_kernel_that_denies_it() {
    // The version of the hosted runner, the one of a new kernel, and the oldest one.
    let newer = |version| newer(Landlock::new(version).unwrap());
    let expected = "A newer kernel denies more: `unix_sockets` needs Linux 7.1, `udp` needs \
                    Linux 7.2.";
    assert_eq!(newer(8), expected);
    assert_eq!(newer(11), "");
    let oldest = newer(3);
    for part in ["`tcp` needs Linux 6.7", "`signals` needs Linux 6.12"] {
        assert!(oldest.contains(part), "{oldest}");
    }
}

#[test]
fn a_directory_that_keeps_a_campaign_is_told_from_one_where_nobody_can_write() {
    let place = std::env::temp_dir().join(format!("doctor-resume-{}", std::process::id()));
    std::fs::create_dir(&place).unwrap();
    let check = resume(&place);
    assert_eq!(
        (check.status, check.value.as_str()),
        (Status::Ok, "possible")
    );
    // Nothing of the trial stays.
    assert_eq!(std::fs::read_dir(&place).unwrap().count(), 0);
    std::fs::remove_dir(&place).unwrap();
    // Nobody creates a directory there, not even root, and it says why.
    let check = resume(Path::new("/proc"));
    assert_eq!(check.status, Status::Unknown);
    assert!(
        check
            .value
            .starts_with("the system could not create the directory: ")
    );
    assert!(check.note.ends_with("where the output directory will be."));
}

#[test]
fn a_trial_that_fails_says_at_which_step() {
    let directory = Directory::open(Path::new("/proc")).unwrap();
    let error = keeps_a_campaign(&directory).unwrap_err();
    assert!(error.starts_with("the system could not create a temporary file: "));
}
