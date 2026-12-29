/*
 * @file directory.rs
 * @brief Tests of open directories and of files that are created whole.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of open directories and of files that are created whole.

use std::error::Error as _;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use splicefuzz_os::directory::{
    Directory, DirectoryError, FileName, NameError, Operation, TEMPORARY_PREFIX,
};
use splicefuzz_os::file::ReadError;

/// @brief Creates an empty directory for one test.
///
/// @param name A name that is unique among the tests.
///
/// @return Its path.
fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("directory-{name}-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    path
}

/// @brief Builds a name.
///
/// @param text The name.
///
/// @return The name.
fn name(text: &str) -> FileName {
    FileName::new(text.as_bytes()).unwrap()
}

/// @brief Creates a FIFO that nobody writes to.
///
/// @param path Its path.
fn fifo(path: &Path) {
    let mode = rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR;
    rustix::fs::mknodat(rustix::fs::CWD, path, rustix::fs::FileType::Fifo, mode, 0).unwrap();
}

/// @brief Gives the permissions of a file.
///
/// @param path The file.
///
/// @return The nine bits.
fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_name_is_one_component() {
    let longest = [b'a'; 255];
    for good in [b"a".as_slice(), b"...", b" ", b"\xff\n", &longest] {
        assert_eq!(FileName::new(good).unwrap().as_bytes(), good);
    }
    for (bad, error, text) in [
        (b"".as_slice(), NameError::Empty, "the name is empty"),
        (b".", NameError::Dots, "the name is `.` or `..`"),
        (b"..", NameError::Dots, "the name is `.` or `..`"),
        (b"../a", NameError::Slash, "the name has a slash"),
        (b"/", NameError::Slash, "the name has a slash"),
        (b"a\0b", NameError::ZeroByte, "the name has a zero byte"),
        (
            &[b'a'; 256],
            NameError::TooLong,
            "the name has more than 255 bytes",
        ),
    ] {
        assert_eq!(FileName::new(bad), Err(error));
        assert_eq!(error.to_string(), text);
    }
    let hostile = FileName::new(b"\x1b[2J\\\xe2\x80\xae").unwrap();
    assert_eq!(hostile.to_string(), r"\x1b[2J\\\xe2\x80\xae");
}

#[test]
fn a_file_is_created_whole_and_only_for_its_owner() {
    let root = directory("create");
    let handle = Directory::open(&root).unwrap();
    let large: Vec<u8> = (0..=255).cycle().take(300_000).collect();
    let longest = "n".repeat(255);
    let files = [("empty", &b""[..]), ("large", &large), (&longest, b"x")];
    for create in [Directory::create_file, Directory::create_file_unsynced] {
        for (file, contents) in files {
            create(&handle, &name(file), contents).unwrap();
            assert_eq!(fs::read(root.join(file)).unwrap(), contents);
            assert_eq!(mode(&root.join(file)), 0o600);
        }
        handle.sync_file_system().unwrap();
        assert_eq!(
            handle.names(3).unwrap(),
            [name("empty"), name("large"), name(&longest)]
        );
        for (file, _) in files {
            fs::remove_file(root.join(file)).unwrap();
        }
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn nothing_that_exists_is_overwritten() {
    let root = directory("exists");
    let outside = directory("exists-outside");
    fs::write(root.join("file"), "old").unwrap();
    fs::create_dir(root.join("directory")).unwrap();
    fifo(&root.join("fifo"));
    symlink("/dev/null", root.join("device")).unwrap();
    symlink(root.join("file"), root.join("link")).unwrap();
    symlink(outside.join("new"), root.join("dangling")).unwrap();
    let handle = Directory::open(&root).unwrap();
    let before = handle.names(100).unwrap();
    for taken in &before {
        let error = handle.create_file(taken, b"new").unwrap_err();
        assert!(
            matches!(error, DirectoryError::Exists),
            "{taken}: {error:?}"
        );
        assert_eq!(error.to_string(), "the name already exists");
        assert!(error.source().is_none());
        let error = handle.create_file_unsynced(taken, b"new").unwrap_err();
        assert!(
            matches!(error, DirectoryError::Exists),
            "{taken}: {error:?}"
        );
        let error = handle.create_directory(taken, 0o700).unwrap_err();
        assert!(
            matches!(error, DirectoryError::Exists),
            "{taken}: {error:?}"
        );
        let error = Directory::create(
            &root.join(std::ffi::OsStr::from_bytes(taken.as_bytes())),
            0o700,
        )
        .unwrap_err();
        assert!(
            matches!(error, DirectoryError::Exists),
            "{taken}: {error:?}"
        );
    }
    // No temporary file is left, and nothing was written through the links.
    assert_eq!(handle.names(100).unwrap(), before);
    assert_eq!(fs::read(root.join("file")).unwrap(), b"old");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    fs::remove_dir_all(root).unwrap();
    fs::remove_dir_all(outside).unwrap();
}

#[test]
fn only_a_regular_file_is_read() {
    let root = directory("read");
    fs::write(root.join("file"), "12345").unwrap();
    fs::create_dir(root.join("directory")).unwrap();
    fifo(&root.join("fifo"));
    let _listener = UnixListener::bind(root.join("socket")).unwrap();
    symlink("file", root.join("link")).unwrap();
    let handle = Directory::open(&root).unwrap();
    let mut contents = b"what was there before".to_vec();
    handle.read_file(&name("file"), 5, &mut contents).unwrap();
    assert_eq!(contents, b"12345");
    let mut read = |text: &str| handle.read_file(&name(text), 4, &mut contents).unwrap_err();
    assert!(matches!(read("file"), ReadError::TooLarge { maximum: 4 }));
    assert!(matches!(read("link"), ReadError::Link));
    for other in ["directory", "fifo", "socket"] {
        assert!(matches!(read(other), ReadError::NotRegular), "{other}");
    }
    let ReadError::System(source) = read("missing") else {
        panic!("there is no such file");
    };
    assert_eq!(source.kind(), ErrorKind::NotFound);
    let devices = Directory::open(Path::new("/dev")).unwrap();
    let error = devices.read_file(&name("null"), 4, &mut contents);
    assert!(matches!(error, Err(ReadError::NotRegular)));

    // The size is known without opening it, and by the same rules.
    assert_eq!(handle.file_size(&name("file")).unwrap(), 5);
    let size = |text: &str| handle.file_size(&name(text)).unwrap_err();
    assert!(matches!(size("link"), ReadError::Link));
    for other in ["directory", "fifo", "socket"] {
        assert!(matches!(size(other), ReadError::NotRegular), "{other}");
    }
    assert!(matches!(size("missing"), ReadError::System(_)));
    let error = devices.file_size(&name("null"));
    assert!(matches!(error, Err(ReadError::NotRegular)));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_directory_is_never_reached_through_a_link() {
    let root = directory("links");
    fs::create_dir(root.join("real")).unwrap();
    fs::create_dir(root.join("real/inner")).unwrap();
    fs::write(root.join("file"), "").unwrap();
    fifo(&root.join("fifo"));
    symlink("real", root.join("link")).unwrap();
    symlink("file", root.join("file-link")).unwrap();
    symlink("loop", root.join("loop")).unwrap();
    let handle = Directory::open(&root).unwrap();
    for link in ["link", "file-link", "loop"] {
        let error = handle.open_directory(&name(link)).unwrap_err();
        assert!(matches!(error, DirectoryError::Link), "{link}: {error:?}");
        assert!(error.to_string().contains("symbolic link"));
        // The end of the path does not change what it is.
        for end in ["", "/", "/.", "//./"] {
            let path = PathBuf::from(format!("{}/{link}{end}", root.display()));
            let error = Directory::open(&path).unwrap_err();
            assert!(matches!(error, DirectoryError::Link), "{path:?}: {error:?}");
        }
    }
    for other in ["file", "fifo"] {
        let error = handle.open_directory(&name(other)).unwrap_err();
        assert!(matches!(error, DirectoryError::NotDirectory), "{error:?}");
        assert_eq!(error.to_string(), "it is not a directory");
    }
    // On the way to it a link is allowed.
    Directory::open(&root.join("link/inner")).unwrap();
    Directory::create(&root.join("link/new"), 0o700).unwrap();
    assert!(root.join("real/new").is_dir());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn directories_are_created_with_the_mode_that_was_asked() {
    let root = directory("mode");
    let created = Directory::create(&root.join("a/"), 0o700).unwrap();
    let inner = created.create_directory(&name("b"), 0o500).unwrap();
    assert_eq!(mode(&root.join("a")), 0o700);
    assert_eq!(mode(&root.join("a/b")), 0o500);
    assert!(inner.is_same(&Directory::open(&root.join("a/b")).unwrap()));
    assert!(!inner.is_same(&created));
    for existing in ["/", "..", "."] {
        let error = Directory::create(Path::new(existing), 0o700).unwrap_err();
        assert!(matches!(error, DirectoryError::Exists), "{existing}");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_error_of_the_system_says_what_failed() {
    let root = directory("system");
    let locked = Directory::create(&root.join("locked"), 0o500).unwrap();
    let missing = root.join("missing/new");
    let long = root.join("n".repeat(256));
    let zero = root.join("a\0b");
    let cases = [
        (
            Directory::open(&missing).map(drop),
            Operation::OpenDirectory,
            ErrorKind::NotFound,
            "the system could not open the directory",
        ),
        (
            Directory::open(Path::new("")).map(drop),
            Operation::OpenDirectory,
            ErrorKind::NotFound,
            "the system could not open the directory",
        ),
        (
            Directory::create(&missing, 0o700).map(drop),
            Operation::OpenDirectory,
            ErrorKind::NotFound,
            "the system could not open the directory",
        ),
        (
            Directory::create(&long, 0o700).map(drop),
            Operation::CreateDirectory,
            ErrorKind::InvalidFilename,
            "the system could not create the directory",
        ),
        (
            Directory::create(&zero, 0o700).map(drop),
            Operation::CreateDirectory,
            ErrorKind::InvalidInput,
            "the system could not create the directory",
        ),
        (
            locked.create_directory(&name("a"), 0o700).map(drop),
            Operation::CreateDirectory,
            ErrorKind::PermissionDenied,
            "the system could not create the directory",
        ),
        (
            locked.create_file(&name("a"), b""),
            Operation::CreateFile,
            ErrorKind::PermissionDenied,
            "the system could not create a temporary file",
        ),
    ];
    for (result, expected, kind, text) in cases {
        let error = result.unwrap_err();
        assert_eq!(error.to_string(), text);
        assert!(error.source().is_some());
        let DirectoryError::System { operation, source } = error else {
            panic!("{error:?}");
        };
        assert_eq!(operation, expected);
        assert_eq!(source.kind(), kind);
        assert!(source.raw_os_error().is_some());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_handle_stays_in_its_directory_when_the_path_changes() {
    let root = directory("replace");
    let outside = directory("replace-outside");
    fs::write(outside.join("secret"), "secret").unwrap();
    fs::create_dir(root.join("work")).unwrap();
    let handle = Directory::open(&root.join("work")).unwrap();
    handle.create_file(&name("one"), b"1").unwrap();

    // Between two operations, somebody puts a link where the directory was.
    fs::rename(root.join("work"), root.join("moved")).unwrap();
    symlink(&outside, root.join("work")).unwrap();

    handle.create_file(&name("two"), b"2").unwrap();
    handle.create_directory(&name("three"), 0o700).unwrap();
    let mut contents = Vec::new();
    let error = handle.read_file(&name("secret"), 100, &mut contents);
    assert!(matches!(error, Err(ReadError::System(_))));
    assert_eq!(
        handle.names(10).unwrap(),
        [name("one"), name("three"), name("two")]
    );
    assert_eq!(fs::read(root.join("moved/two")).unwrap(), b"2");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);

    // A directory that was removed takes nothing more.
    fs::remove_dir_all(root.join("moved")).unwrap();
    let error = handle.create_file(&name("four"), b"4").unwrap_err();
    assert!(matches!(
        error,
        DirectoryError::System {
            operation: Operation::CreateFile,
            ..
        }
    ));
    fs::remove_dir_all(root).unwrap();
    fs::remove_dir_all(outside).unwrap();
}

#[test]
fn a_list_has_a_limit_and_an_order() {
    let root = directory("list");
    let handle = Directory::open(&root).unwrap();
    assert_eq!(handle.names(0).unwrap(), []);
    let names = [b"B".as_slice(), b"a", b"a\n", b"b", b"\xff"];
    for name in names {
        fs::write(root.join(std::ffi::OsStr::from_bytes(name)), "").unwrap();
    }
    let listed = handle.names(5).unwrap();
    assert!(listed.iter().map(FileName::as_bytes).eq(names));
    let error = handle.names(4).unwrap_err();
    assert!(matches!(error, DirectoryError::TooManyNames { maximum: 4 }));
    assert_eq!(error.to_string(), "it has more than 4 entries");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_temporary_name_is_told_by_its_start() {
    assert!(name(&format!("{TEMPORARY_PREFIX}1-2")).is_temporary());
    assert!(!name("id:000000").is_temporary());
}

#[test]
fn a_log_is_new_and_grows_at_its_end() {
    use std::io::Write as _;

    let root = directory("log");
    let open = Directory::open(&root).unwrap();
    let mut log = open.create_log(&name("log")).unwrap();
    assert_eq!(fs::read(root.join("log")).unwrap(), b"");
    assert_eq!(mode(&root.join("log")), 0o600);
    log.write_all(b"one\n").unwrap();
    // Whoever cuts it does not leave a hole.
    fs::write(root.join("log"), b"").unwrap();
    log.write_all(b"two\n").unwrap();
    assert_eq!(fs::read(root.join("log")).unwrap(), b"two\n");

    symlink(root.join("elsewhere"), root.join("link")).unwrap();
    for taken in ["log", "link"] {
        let error = open.create_log(&name(taken)).unwrap_err();
        assert!(matches!(error, DirectoryError::Exists), "{error:?}");
    }
    assert!(!root.join("elsewhere").exists());
    assert_eq!(fs::read(root.join("log")).unwrap(), b"two\n");

    // The directory was removed while it was open.
    let gone = Directory::create(&root.join("gone"), 0o700).unwrap();
    fs::remove_dir(root.join("gone")).unwrap();
    let error = gone.create_log(&name("log")).unwrap_err();
    assert_eq!(error.to_string(), "the system could not create the file");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_file_is_replaced_whole_and_a_link_is_not_followed() {
    let path = directory("replace-file");
    let handle = Directory::open(&path).unwrap();
    handle.replace_file(&name("state"), b"first").unwrap();
    assert_eq!(fs::read(path.join("state")).unwrap(), b"first");
    assert_eq!(mode(&path.join("state")), 0o600);
    handle.replace_file(&name("state"), b"2").unwrap();
    assert_eq!(fs::read(path.join("state")).unwrap(), b"2");

    fs::write(path.join("other"), "untouched").unwrap();
    symlink("other", path.join("link")).unwrap();
    handle.replace_file(&name("link"), b"new").unwrap();
    assert_eq!(fs::read(path.join("other")).unwrap(), b"untouched");
    assert_eq!(fs::read(path.join("link")).unwrap(), b"new");
    assert!(!path.join("link").is_symlink());

    fs::create_dir(path.join("folder")).unwrap();
    let error = handle.replace_file(&name("folder"), b"x").unwrap_err();
    let renaming = Operation::Rename;
    assert!(
        matches!(error, DirectoryError::System { operation, .. } if operation == renaming),
        "{error:?}"
    );
    // Nothing is left of the attempt.
    assert_eq!(handle.names(10).unwrap().len(), 4);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_log_goes_on_after_its_first_bytes() {
    use std::io::Write as _;

    let path = directory("continue");
    let handle = Directory::open(&path).unwrap();
    let log = name("log");
    fs::write(path.join("log"), "one\ntwo\nthr").unwrap();
    let (mut file, more) = handle.continue_log(&log, 8).unwrap();
    assert_eq!(more, 3);
    file.write_all(b"new\n").unwrap();
    assert_eq!(fs::read(path.join("log")).unwrap(), b"one\ntwo\nnew\n");
    let (_, more) = handle.continue_log(&log, 12).unwrap();
    assert_eq!(more, 0);

    let error = handle.continue_log(&log, 13).unwrap_err();
    assert!(matches!(error, DirectoryError::Shorter { expected: 13 }));
    assert_eq!(error.to_string(), "it has less than 13 bytes");
    assert!(error.source().is_none());
    assert_eq!(fs::read(path.join("log")).unwrap(), b"one\ntwo\nnew\n");

    symlink("log", path.join("link")).unwrap();
    let error = handle.continue_log(&name("link"), 0).unwrap_err();
    assert!(matches!(error, DirectoryError::Link), "{error:?}");
    for (other, kind) in [
        ("missing", ErrorKind::NotFound),
        ("dir", ErrorKind::InvalidInput),
    ] {
        fs::create_dir_all(path.join("dir")).unwrap();
        let error = handle.continue_log(&name(other), 0).unwrap_err();
        let DirectoryError::System { source, .. } = error else {
            panic!("{error:?}");
        };
        assert_eq!(source.kind(), kind);
    }
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_file_is_removed_and_nothing_that_a_link_leads_to() {
    let path = directory("remove");
    let handle = Directory::open(&path).unwrap();
    fs::write(path.join("file"), "x").unwrap();
    symlink("file", path.join("link")).unwrap();
    fs::create_dir(path.join("folder")).unwrap();
    assert!(handle.remove_file(&name("link")).unwrap());
    assert!(path.join("file").exists());
    assert!(handle.remove_file(&name("file")).unwrap());
    assert!(!handle.remove_file(&name("file")).unwrap());
    let error = handle.remove_file(&name("folder")).unwrap_err();
    assert_eq!(error.to_string(), "the system could not remove the file");
    assert!(path.join("folder").exists());
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn only_one_has_the_lock() {
    let path = directory("lock");
    let handle = Directory::open(&path).unwrap();
    fs::write(path.join("file"), "x").unwrap();
    symlink("file", path.join("link")).unwrap();
    let lock = handle.lock(&name("file")).unwrap();
    let error = handle.lock(&name("file")).unwrap_err();
    assert!(matches!(error, DirectoryError::Locked), "{error:?}");
    assert_eq!(error.to_string(), "another process has its lock");
    drop(lock);
    drop(handle.lock(&name("file")).unwrap());
    let error = handle.lock(&name("link")).unwrap_err();
    assert!(matches!(error, DirectoryError::Link), "{error:?}");
    let error = handle.lock(&name("missing")).unwrap_err();
    assert_eq!(error.to_string(), "the system could not lock the file");
    fs::remove_dir_all(path).unwrap();
}
