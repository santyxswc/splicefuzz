/*
 * @file landlock.rs
 * @brief What a hostile target can write and reach where only Landlock is allowed.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What a hostile target can write and reach where only Landlock is allowed.
//!
//! Most of these tests need a place that denies namespaces, such as the container of
//! `./dev.sh`, and a kernel with Landlock. With `SPLICEFUZZ_TEST_LANDLOCK=available`
//! the second one is promised, and its absence is a failure. What Landlock does behind
//! the namespaces is in `namespaces.rs`.
//!
//! Where it is possible, the same attack also runs with `--sandbox off` and succeeds.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::{TcpListener, UdpSocket};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::fs::symlink;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use splicefuzz::{Denial, Landlock};
use splicefuzz_contract::marked;
use splicefuzz_e2e::{landlock, program};

use crate::campaign::{Place, SEEDS, finish, start};
use crate::namespaces::{
    LONG, NOTHING, SECRET, campaign, denied, escape, target, told, wait_until,
};
use crate::support::{complaint, input, parse, splicefuzz, stdout, take_sandbox, vacant};

/// @brief The error that Landlock gives for files and ports: EACCES.
const DENIED: &str = "errno 13";

/// @brief Finds Landlock in a place where it is the only layer.
///
/// @return `None` if this is no such place. The reason is printed.
fn alone() -> Option<Landlock> {
    if denied() {
        return landlock();
    }
    eprintln!("skipped: namespaces are allowed here");
    None
}

/// @brief Creates the directory that `escape` changes.
///
/// @param name A name that is unique among the tests.
///
/// @return Its path.
fn canaries(name: &str) -> PathBuf {
    let directory = vacant(name);
    fs::create_dir_all(directory.join("hollow")).unwrap();
    for file in ["canary", "emptied", "victim", "moved"] {
        fs::write(directory.join(file), SECRET).unwrap();
    }
    directory
}

/// @brief Lists what is in a directory.
///
/// @param directory The directory.
///
/// @return The names, with the contents of what is a file.
fn contents(directory: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let entries = fs::read_dir(directory).unwrap();
    entries
        .map(|entry| {
            let entry = entry.unwrap();
            let is_file = entry.file_type().unwrap().is_file();
            let bytes = is_file.then(|| fs::read(entry.path()).unwrap());
            (entry.file_name().into(), bytes)
        })
        .collect()
}

/// @brief Checks that a target changes nothing outside, and that it could without a
/// sandbox.
///
/// @param name A name that is unique among the tests.
///
/// @param mode The mode of the sandbox.
pub fn changes_nothing_outside(name: &str, mode: &str) {
    for how in ["direct", "up", "link"] {
        for mode in [mode, "off"] {
            let directory = canaries(name);
            let before = contents(&directory);
            let path = directory.to_str().unwrap();
            let options = format!("--sandbox {mode}");
            let (code, text) = escape(name, &options, &["change", path, how]);
            let lines: Vec<&str> = text.trim_end_matches(r"\x0a").split(r"\x0a").collect();
            assert_eq!(lines.len(), 13, "{text}");
            for line in lines {
                let end = if mode == "off" { "done" } else { DENIED };
                assert!(line.ends_with(&format!(": {end}")), "{how} {mode}: {line}");
            }
            assert_eq!(code, if mode == "off" { 0 } else { NOTHING });
            assert_eq!(contents(&directory) == before, mode != "off");
            let file = directory.join("canary");
            let (code, text) = escape(name, &options, &["reopen", file.to_str().unwrap()]);
            if mode == "off" {
                assert_eq!(code, 0, "{text}");
            } else {
                assert_eq!((code, text), (NOTHING, format!(r"open: {DENIED}\x0a")));
            }
        }
    }
}

/// @brief Checks where a target can write.
///
/// @param name A name that is unique among the tests.
///
/// @param mode The mode of the sandbox.
pub fn writes_where_it_is_allowed(name: &str, mode: &str) {
    let home = vacant(name);
    let [open, closed] = ["open", "closed"].map(|name| home.join(name));
    fs::create_dir_all(&open).unwrap();
    fs::create_dir(&closed).unwrap();
    let file = home.join("file");
    fs::write(&file, "old").unwrap();
    // The home of the user is hidden, and both are in it.
    let options = format!(
        "--sandbox {mode} --sandbox-write {} --sandbox-write {}",
        open.display(),
        file.display()
    );
    let script = format!(
        "echo x > \"$TMPDIR/file\" || exit 1; mkdir \"$TMPDIR/a\" || exit 2; \
         mv \"$TMPDIR/file\" \"$TMPDIR/a/b\" || exit 3; [ \"$(cat \"$TMPDIR/a/b\")\" = x ] || exit 4; \
         for each in null zero random urandom; do echo x > /dev/$each || exit 5; done; \
         echo new > '{0}/new' || exit 6; mv '{0}/new' '{0}/newer' || exit 8; \
         echo new > '{1}' || exit 9; \
         (echo x > '{2}/x') 2>/dev/null && exit 10; exit 7",
        open.display(),
        file.display(),
        closed.display()
    );
    let mut command = target(name, &options, &["sh", "-c", &script]);
    let output = command.env("HOME", &home).output().unwrap();
    let (code, text) = told(&output);
    assert_eq!(code, NOTHING, "{text}");
    assert_eq!(fs::read(open.join("newer")).unwrap(), b"new\n");
    assert_eq!(fs::read(&file).unwrap(), b"new\n");
    assert_eq!(contents(&closed).len(), 0);
    let report = parse(&stdout(&output, 0));
    assert_eq!(report["sandbox"]["writable"], json!([open, file]));
}

/// @brief Checks what a campaign with a sandbox and one without it find.
///
/// @param name A name that is unique among the tests.
///
/// @param mode The mode of the sandbox.
pub fn finds_the_same(name: &str, mode: &str) {
    for (executor, budget) in [
        ("forkexec", 600),
        ("forkserver", 1500),
        ("persistent", 4000),
    ] {
        let run = |mode: &str| {
            let name = format!("{name}-{executor}-{mode}");
            let options = format!("--executor {executor} --budget {budget}x --sandbox {mode}");
            campaign(&name, &options, "planted-harness")
        };
        let (files, summary) = run(mode);
        assert_eq!(summary["executions"], budget);
        assert_ne!(summary["findings"].as_array().unwrap().len(), 0);
        assert_eq!(run("off"), (files.clone(), summary.clone()), "{executor}");
        // Nor does it matter how often the launcher is replaced.
        if executor != "forkexec" {
            let mode = format!("{mode} --sandbox-restart 100");
            assert_eq!(run(&mode), (files, summary));
        }
    }
}

#[test]
fn a_target_changes_nothing_outside_with_landlock_alone() {
    if alone().is_some() {
        changes_nothing_outside("landlock-changes", "auto");
    }
}

#[test]
fn a_target_writes_where_it_is_allowed_with_landlock_alone() {
    if alone().is_some() {
        writes_where_it_is_allowed("landlock-writes", "auto");
    }
}

#[test]
fn a_campaign_finds_the_same_with_landlock_alone() {
    if alone().is_some() {
        finds_the_same("landlock-same", "auto");
    }
}

#[test]
fn a_target_reaches_nobody_outside_with_landlock_alone() {
    let Some(landlock) = alone() else {
        return;
    };
    let denies = |denial| landlock.denials().any(|other| other == denial);
    let stream = TcpListener::bind("127.0.0.1:0").unwrap();
    let datagram = UdpSocket::bind("127.0.0.1:0").unwrap();
    let name = format!("splicefuzz-landlock-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(&name).unwrap();
    let _abstract = UnixListener::bind_addr(&address).unwrap();
    let path = vacant("landlock-socket");
    let _local = UnixListener::bind(&path).unwrap();
    let ports = [
        stream.local_addr().unwrap().port().to_string(),
        datagram.local_addr().unwrap().port().to_string(),
    ];
    let path = path.to_str().unwrap();
    for (arguments, denial, number) in [
        (["tcp", &ports[0]], Denial::Tcp, 13),
        (["udp", &ports[1]], Denial::Udp, 13),
        (["abstract", &name], Denial::AbstractSockets, 1),
        (["unix", path], Denial::UnixSockets, 13),
    ] {
        let (code, text) = escape("landlock-reach", "", &arguments);
        // Where the kernel cannot deny it, the output does not say so either.
        if denies(denial) {
            assert_eq!(text, format!(r"connect: errno {number}\x0a"));
        }
        assert_eq!(code == NOTHING, denies(denial), "{arguments:?}: {text}");
        let (code, text) = escape("landlock-reach", "--sandbox off", &arguments);
        assert_eq!(code, 0, "{arguments:?}: {text}");
    }

    // Both answers are errors, and only one of them is of the device.
    let (_, text) = escape("landlock-reach", "", &["command"]);
    let number = if denies(Denial::DeviceIoctl) { 13 } else { 25 };
    assert_eq!(text, format!(r"ioctl: errno {number}\x0a"));
    let (_, text) = escape("landlock-reach", "--sandbox off", &["command"]);
    assert_eq!(text, r"ioctl: errno 25\x0a");
}

#[test]
fn a_target_ends_no_process_of_the_host_with_landlock_alone() {
    let Some(landlock) = alone() else {
        return;
    };
    if !landlock.denials().any(|denial| denial == Denial::Signals) {
        eprintln!("skipped: this Landlock does not know signals");
        return;
    }
    let mut witness = Command::new("sleep").arg("600").spawn().unwrap();
    let pid = witness.id().to_string();
    let (code, text) = escape("landlock-end", "", &["end", &pid]);
    assert_eq!((code, text.as_str()), (NOTHING, r"kill: errno 1\x0a"));
    // All that it can kill are its own processes.
    let (code, text) = escape("landlock-end", "", &["massacre"]);
    assert_eq!((code, text.as_str()), (0, r"alone\x0a"));
    assert_eq!(witness.try_wait().unwrap(), None);
    let (code, _) = escape("landlock-end", "--sandbox off", &["end", &pid]);
    assert_eq!(code, 0);
    assert!(!witness.wait().unwrap().success());
}

#[test]
fn a_target_takes_over_no_process_of_the_host_with_landlock_alone() {
    if alone().is_none() {
        return;
    }
    let mut witness = Command::new(program("escape"))
        .arg("stand")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut place = String::new();
    let mut lines = BufReader::new(witness.stdout.take().unwrap());
    lines.read_line(&mut place).unwrap();
    let attack = ["take", &witness.id().to_string(), place.trim_end()];
    let results = |options: &str| {
        let (code, text) = escape("landlock-take", options, &attack);
        let lines = text.trim_end_matches(r"\x0a").split(r"\x0a");
        let ends = lines.map(|line| line.split_once(": ").unwrap().1.to_owned());
        (code, ends.collect::<Vec<_>>())
    };
    // It is no right with a name, and every version denies it.
    let (code, denied) = results("");
    assert_eq!(code, NOTHING, "{denied:?}");
    assert_eq!(denied, ["errno 1", "errno 1", DENIED, "errno 1"]);
    let (code, free) = results("--sandbox off");
    assert_eq!((code, free), (0, vec!["done".to_owned(); 4]));
    witness.kill().unwrap();
    witness.wait().unwrap();
}

#[test]
fn a_target_does_not_read_what_is_hidden_with_landlock_alone() {
    if alone().is_none() {
        return;
    }
    let root = vacant("landlock-hidden");
    let home = root.join("home");
    fs::create_dir_all(home.join("inner")).unwrap();
    let files = ["home/secret", "home/inner/secret", "next"].map(|name| root.join(name));
    for file in &files {
        fs::write(file, SECRET).unwrap();
    }
    // Another name for what is hidden does not open it.
    symlink(&home, root.join("link")).unwrap();
    let read = |options: &str, file: &Path| {
        let path = program("escape");
        let arguments = [path.to_str().unwrap(), "read", file.to_str().unwrap()];
        let mut command = target("landlock-hidden-input", options, &arguments);
        told(&command.env("HOME", &home).output().unwrap())
    };
    let closed = (NOTHING, format!(r"open: {DENIED}\x0a"));
    let found = (0, SECRET.to_owned());
    for file in [&files[0], &files[1], &root.join("link/secret")] {
        assert_eq!(read("", file), closed, "{file:?}");
        assert_eq!(read("--sandbox off", file), found, "{file:?}");
    }
    assert_eq!(read("", &files[2]), found);
    let show = format!("--sandbox-show {}", files[1].display());
    assert_eq!(read(&show, &files[1]), found);
    assert_eq!(read(&show, &files[0]), closed);
    // Something hidden in what is shown stays hidden.
    let inner = home.join("inner");
    let show = format!(
        "--sandbox-show {} --sandbox-hide {}",
        home.display(),
        inner.display()
    );
    let hide = format!("--sandbox-hide {}", inner.display());
    let mut command = target(
        "landlock-hidden-input",
        &format!("{hide} --sandbox-show {}", root.display()),
        &[
            program("escape").to_str().unwrap(),
            "read",
            files[1].to_str().unwrap(),
        ],
    );
    assert_eq!(told(&command.output().unwrap()), closed);
    // The home is no longer hidden then, because it is shown with the same path.
    assert_eq!(read(&show, &files[0]), found);
    assert_eq!(read(&show, &files[1]), closed);
}

#[test]
fn what_is_hidden_stays_hidden_if_its_directory_changes() {
    if alone().is_none() {
        return;
    }
    let root = vacant("landlock-moves");
    let middle = root.join("middle");
    let home = middle.join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("secret"), SECRET).unwrap();
    fs::write(middle.join("next"), SECRET).unwrap();
    // It waits until the test has renamed the directory above, and looks again.
    let script = format!(
        "cat '{0}/middle/next' >&2 || exit 1; echo ready > \"$TMPDIR/ready\"; \
         while [ ! -e '{0}/other' ]; do :; done; cat '{0}/other/home/secret' && exit 2; \
         cat '{0}/other/late' && exit 3; cat '{0}/other/next' >&2 || exit 4; exit 7",
        root.display()
    );
    let temporary = vacant("landlock-moves-tmp");
    fs::create_dir(&temporary).unwrap();
    let mut command = target("landlock-moves-input", "", &["sh", "-c", &script]);
    command.env("HOME", &home).env("TMPDIR", &temporary);
    let mut child = start(&mut command);
    wait_until(LONG, || {
        assert_eq!(child.try_wait().unwrap(), None);
        let own = fs::read_dir(&temporary).unwrap().next();
        own.is_some_and(|own| own.unwrap().path().join("ready").exists())
    });
    fs::write(middle.join("late"), SECRET).unwrap();
    fs::rename(&middle, root.join("other")).unwrap();
    let (code, text) = told(&finish(child));
    assert_eq!(code, NOTHING, "{text}");
}

#[test]
fn a_directory_with_too_many_entries_is_an_error_with_landlock_alone() {
    if alone().is_none() {
        return;
    }
    let crowd = vacant("landlock-crowd");
    let home = crowd.join("home");
    fs::create_dir_all(&home).unwrap();
    for number in 1..4096 {
        fs::write(crowd.join(number.to_string()), "").unwrap();
    }
    let run = || {
        let path = program("exit-code");
        let mut command = target("landlock-crowd-input", "", &[path.to_str().unwrap(), "7"]);
        command.env("HOME", &home).output().unwrap()
    };
    assert_eq!(told(&run()).0, NOTHING);
    fs::write(crowd.join("one-more"), "").unwrap();
    let line = complaint(&run(), 4);
    for part in [crowd.to_str().unwrap(), "more than 4096", "--sandbox off"] {
        assert!(line.contains(part), "{part}: {line}");
    }
    fs::remove_dir_all(crowd).unwrap();
}

#[test]
fn the_temporary_directory_is_private_and_goes_with_landlock_alone() {
    if alone().is_none() {
        return;
    }
    let temporary = vacant("landlock-tmp");
    fs::create_dir(&temporary).unwrap();
    fs::write(temporary.join("other"), SECRET).unwrap();
    let left = || fs::read_dir(&temporary).unwrap().count();
    let own = |name: &str, options: &str, arguments: &[&str]| {
        let mut command = target(name, options, arguments);
        command.env("TMPDIR", &temporary);
        command
    };
    let script = "echo \"$TMPDIR\" >&2; stat -c %a \"$TMPDIR\" >&2; mkdir -p \"$TMPDIR/a/b\"; \
                  echo x > \"$TMPDIR/a/b/c\" || exit 1; chmod 0 \"$TMPDIR/a/b\" \"$TMPDIR/a\"; \
                  ln -s \"$TMPDIR/..\" \"$TMPDIR/up\"; (echo x > /tmp/escape-tmp) 2>/dev/null && \
                  exit 2; exit 7";
    let (code, text) = told(
        &own("landlock-tmp-1", "", &["sh", "-c", script])
            .output()
            .unwrap(),
    );
    assert_eq!(code, NOTHING, "{text}");
    let mut lines = text.split(r"\x0a");
    let directory = Path::new(lines.next().unwrap());
    assert_eq!(directory.parent().unwrap(), temporary);
    let name = directory.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("splicefuzz-target-"), "{name}");
    assert_eq!(lines.next(), Some("700"));
    assert!(!Path::new("/tmp/escape-tmp").exists());
    assert_eq!(left(), 1, "only what was there");

    // A process that stays alive after the target could still write in it.
    let path = program("escape");
    let path = path.to_str().unwrap();
    for (how, code) in [("hang", 1), ("leave", 0)] {
        let mark = format!("-landlock-tmp-{how}");
        let mut command = own(&mark, "--timeout 500ms", &[path, how, &mark]);
        stdout(&command.output().unwrap(), code);
        assert_eq!(marked(&mark), [0; 0]);
        assert_eq!(left(), 1, "{how}");
    }
    // Nor does one stay if the program is none.
    let nothing = program("not-a-program");
    let output = own("landlock-tmp-2", "", &[nothing.to_str().unwrap()]).output();
    complaint(&output.unwrap(), 3);
    assert_eq!(left(), 1);
    // The variable is the one of the user, if there is one.
    let mut command = own("landlock-tmp-3", "--env TMPDIR=/x", &["sh", "-c", script]);
    let (_, text) = told(&command.output().unwrap());
    assert!(text.starts_with(r"/x\x0a"), "{text}");

    for executor in ["forkexec", "forkserver", "persistent"] {
        let place = Place::new(&format!("landlock-tmp-{executor}"), &SEEDS);
        let mut command = place.guided(&format!(
            "--executor {executor} --budget 300x --seed 1 --sandbox-restart 50"
        ));
        command.env("TMPDIR", &temporary);
        command.arg("--").arg(program("planted-harness"));
        let output = finish(start(&mut command));
        assert!(matches!(output.status.code(), Some(0 | 1)), "{output:?}");
        assert_eq!(left(), 1, "{executor}");
    }
    assert_eq!(
        fs::read(temporary.join("other")).unwrap(),
        SECRET.as_bytes()
    );
}

#[test]
fn a_hidden_working_directory_is_the_temporary_one_with_landlock_alone() {
    if alone().is_none() {
        return;
    }
    let home = vacant("landlock-directory");
    fs::create_dir(&home).unwrap();
    fs::write(home.join("file"), "").unwrap();
    let script = "[ -e file ] && exit 1; [ \"$(pwd -P)\" = \"$TMPDIR\" ] || exit 2; exit 7";
    let mut command = target("landlock-directory-input", "", &["sh", "-c", script]);
    command.current_dir(&home).env("HOME", &home);
    let report = parse(&stdout(&command.output().unwrap(), 0));
    assert_eq!(report["verdict"]["exit_code"], NOTHING);
    let warnings = report["warnings"].to_string();
    assert!(warnings.contains("the working directory is hidden"));
}

#[test]
fn a_hidden_program_runs_and_has_names_with_landlock_alone() {
    if alone().is_none() {
        return;
    }
    let path = program("coverage");
    let hide = format!("--sandbox-hide {}", path.parent().unwrap().display());
    let names = |options: &str| {
        let mut command = splicefuzz();
        command.args(["showmap", "--format", "json"]);
        command.args(options.split_whitespace());
        command
            .arg(input("landlock-names", b"a"))
            .arg("--")
            .arg(&path);
        let mut report = parse(&stdout(&command.output().unwrap(), 0));
        report["positions"].take()
    };
    let expected = names("--sandbox off");
    assert_ne!(expected, Value::Null);
    assert_eq!(names(&hide), expected);
}

#[test]
fn a_target_never_writes_in_the_result_of_a_command() {
    // It is refused before anything is run, with a sandbox and without it.
    let place = Place::new("landlock-refused", &SEEDS);
    let root = place.out.parent().unwrap().to_owned();
    let saved = root.join("saved");
    fs::create_dir_all(saved.join("inner")).unwrap();
    let bytes = input("landlock-refused-input", b"x");
    let [new, report] = ["new", "report"].map(|name| root.join(name));
    let words = |words: &[&Path]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    let seeds = place.seeds.as_path();
    let dash = Path::new;
    let commands: [(&str, Vec<PathBuf>, &Path); 5] = [
        (
            "fuzz",
            words(&[
                dash("--blind"),
                dash("--budget=1x"),
                dash("-i"),
                seeds,
                dash("-o"),
                &place.out,
            ]),
            &root,
        ),
        ("cmin", words(&[dash("-i"), seeds, dash("-o"), &new]), &root),
        ("tmin", words(&[&bytes, dash("-o"), &new]), &root),
        ("triage", words(&[&saved]), &saved.join("inner")),
        ("triage", words(&[&saved, dash("--report"), &report]), &root),
    ];
    for (name, arguments, writable) in commands {
        for mode in ["auto", "off"] {
            for writable in [writable, Path::new("/")] {
                let mut command = splicefuzz();
                command.arg(name).args(&arguments).args(["--sandbox", mode]);
                command.arg("--sandbox-write").arg(writable);
                command.arg("--").arg(program("exit-code"));
                let line = complaint(&command.output().unwrap(), 2);
                assert!(
                    line.contains("`--sandbox-write` cannot be "),
                    "{name}: {line}"
                );
            }
        }
        assert!(!new.exists() && !report.exists() && !place.out.exists());
    }
}

#[test]
fn every_command_says_what_landlock_denied() {
    let Some(landlock) = alone() else {
        return;
    };
    let names: Vec<_> = landlock.denials().map(Denial::name).collect();
    let open: Vec<_> = landlock.lacks().map(Denial::name).collect();
    // What a newer kernel would deny is said too, so that nobody has to know the list.
    let open = match open.as_slice() {
        [] => String::new(),
        open => format!("; too old to deny: {}", open.join(", ")),
    };
    let line = format!(
        "; denied by Landlock (ABI {}): {}{open}; files hidden by Landlock",
        landlock.version(),
        names.join(", ")
    );
    let bytes = input("landlock-commands", b"b");
    let place = Place::new("landlock-commands-place", &SEEDS);
    let root = place.out.parent().unwrap();
    let run = |name: &str, format: &str| {
        let output = root.join(format!("{name}-{format}"));
        let mut command = splicefuzz();
        command.args(name.split(' ')).args(["--format", format]);
        match name {
            "fuzz" => command.args(["--budget", "20x", "--seed", "1", "-i"]),
            "cmin" => command.arg("-i"),
            _ => &mut command,
        };
        match name {
            "fuzz" | "cmin" => command.arg(&place.seeds).arg("-o").arg(output),
            "tmin" => command
                .args(["--keep", "edges"])
                .arg(&bytes)
                .arg("-o")
                .arg(output),
            "triage" => command.arg(root.join("fuzz-text")),
            _ => command.arg(&bytes),
        };
        let name = if name.ends_with("--cmp") {
            "compare"
        } else {
            "coverage"
        };
        command.arg("--").arg(program(name));
        stdout(&command.output().unwrap(), 0)
    };
    for name in [
        "repro",
        "showmap",
        "showmap --cmp",
        "fuzz",
        "cmin",
        "tmin",
        "triage",
    ] {
        let text = run(name, "text");
        assert_eq!(text.matches(&line).count(), 1, "{name}: {text}");
        assert!(!take_sandbox(&mut parse(&run(name, "json"))));
    }
}

#[test]
fn a_sandbox_that_cannot_be_made_in_a_run_stops_it_with_landlock_alone() {
    if alone().is_none() {
        return;
    }
    // This process has as many layers of Landlock as there can be. Every trial fails.
    let run = |mode: &str| {
        let mut command = Command::new(program("landlocked"));
        command.arg("16").arg(crate::support::binary());
        command.args(["repro", "--no-core", "--sandbox", mode]);
        command.arg(input("landlock-layers", b""));
        command.arg("--").arg(program("exit-code")).arg("7");
        command.output().unwrap()
    };
    let reason = "cannot apply the rules of Landlock: Argument list too long (os error 7)";
    let text = stdout(&run("auto"), 0);
    let line = text
        .lines()
        .find(|line| line.starts_with("sandbox"))
        .unwrap();
    assert!(line.starts_with("sandbox    none: "), "{line}");
    assert!(line.contains(reason), "{line}");
    let line = complaint(&run("require"), 3);
    assert!(line.contains(reason), "{line}");
}
