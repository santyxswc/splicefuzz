/*
 * @file file.rs
 * @brief Tests of reading files that can be traps.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of reading files that can be traps.

use std::error::Error as _;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use splicefuzz_os::file::{ReadError, check_program, find_program, read_regular};

/// @brief Creates an empty directory for one test.
///
/// @param name A name that is unique among the tests.
///
/// @return Its path.
fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("file-{name}-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    path
}

#[test]
fn a_file_is_read_up_to_the_limit_and_not_beyond() {
    let root = directory("limit");
    let path = root.join("input");
    fs::write(&path, b"12345").unwrap();
    for maximum in [5, 6, u64::MAX] {
        assert_eq!(read_regular(&path, maximum).unwrap(), b"12345");
    }
    let error = read_regular(&path, 4).unwrap_err();
    assert!(matches!(error, ReadError::TooLarge { maximum: 4 }));
    assert_eq!(error.to_string(), "it has more than 4 bytes");
    fs::write(&path, b"").unwrap();
    assert_eq!(read_regular(&path, 0).unwrap(), b"");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn what_is_not_a_regular_file_is_refused_without_waiting() {
    let root = directory("types");
    let fifo = root.join("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();
    let socket = root.join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    for path in [&root, &fifo, &socket, Path::new("/dev/zero")] {
        let error = read_regular(path, 100).unwrap_err();
        assert!(
            matches!(error, ReadError::NotRegular),
            "{}: {error:?}",
            path.display()
        );
        assert!(error.source().is_none());
        assert_eq!(error.to_string(), "it is not a regular file");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_link_is_refused_only_at_the_end_of_the_path() {
    let root = directory("links");
    fs::create_dir(root.join("real")).unwrap();
    fs::write(root.join("real/input"), b"x").unwrap();
    symlink("real/input", root.join("link")).unwrap();
    symlink("real", root.join("directory")).unwrap();
    symlink("loop", root.join("loop")).unwrap();

    let error = read_regular(&root.join("link"), 100).unwrap_err();
    assert!(matches!(error, ReadError::Link), "{error:?}");
    assert!(error.to_string().contains("symbolic link"));
    assert_eq!(
        read_regular(&root.join("directory/input"), 100).unwrap(),
        b"x"
    );
    // The number of the error is the one of a link, and the file is not one.
    let error = read_regular(&root.join("loop/input"), 100).unwrap_err();
    assert!(matches!(error, ReadError::System(_)), "{error:?}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_file_that_is_not_there_is_an_error_of_the_system() {
    let error = read_regular(Path::new("/nonexistent/input"), 100).unwrap_err();
    assert!(error.source().is_some());
    assert_eq!(error.to_string(), "the system could not read it");
    let ReadError::System(source) = error else {
        panic!("{error:?}");
    };
    assert_eq!(source.kind(), ErrorKind::NotFound);
}

#[test]
fn a_program_is_looked_up_in_the_path_of_this_process() {
    let shell = find_program("sh".as_ref()).unwrap();
    assert!(shell.is_absolute() && shell.ends_with("sh"));
    assert_eq!(find_program("no-such-program".as_ref()), None);
}

#[test]
fn a_program_is_a_regular_file_that_can_be_executed() {
    let root = directory("program");
    fs::write(root.join("text"), b"").unwrap();
    symlink("/bin/sh", root.join("link")).unwrap();
    check_program(Path::new("/bin/sh")).unwrap();
    check_program(&root.join("link")).unwrap();
    for (path, kind) in [
        (root.join("text"), ErrorKind::PermissionDenied),
        (root.clone(), ErrorKind::PermissionDenied),
        (root.join("missing"), ErrorKind::NotFound),
    ] {
        assert_eq!(check_program(&path).unwrap_err().kind(), kind, "{path:?}");
    }
    fs::remove_dir_all(root).unwrap();
}
