/*
 * @file main.rs
 * @brief Kills campaigns at any moment, fills their disk and lies to them, and checks that
 *        they go on as if nothing had happened.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Kills campaigns at any moment, fills their disk and lies to them, and checks that
//! they go on as if nothing had happened.
//!
//! What is done to a campaign and how two of them are compared is in `testing/chaos`. The
//! tests are here because cargo tells only this package where its binary is.
//!
//! Most of them need minutes. They are ignored unless they are asked for, and have a job of
//! their own in CI: `CONTRIBUTING.md` has the command. A few cuts and the checkpoints that
//! lie are always tried.

use std::fs;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use splicefuzz_chaos::{
    Rng, SEED, Scene, Stranger, Tree, Victim, cut_again_and_again, draw, finish, tree,
};
use splicefuzz_e2e::{namespaces_are_promised as promised, program};

/// @brief Every way of running an input.
const EXECUTORS: [&str; 3] = ["forkexec", "forkserver", "persistent"];

/// @brief The options of all these campaigns. What is found depends on none of the
/// deadlines, which no input reaches.
const OPTIONS: &str = "--seed 7 --deterministic --timeout 200s --max-findings 5 --trim";

/// @brief The variable that ends the program at a step of its writing.
const DIE_AT_STEP: &str = "SPLICEFUZZ_TEST_DIE_AT_STEP";

/// @brief The program under test.
///
/// @return Its path.
fn binary() -> PathBuf {
    env!("CARGO_BIN_EXE_splicefuzz").into()
}

/// @brief Prepares a campaign whose target has two bugs.
///
/// @param name A name that is unique among the tests.
///
/// @param options More options.
///
/// @return The campaign.
fn scene(name: &str, options: &str) -> Scene {
    // In the container it is in memory. A kill ends a process and not the system, so what
    // a disk does with a file that is synced is not what these tests are about, and they
    // sync thousands of times.
    let root = std::env::temp_dir().join(format!("chaos-{}-{name}", std::process::id()));
    let target = program("planted-harness");
    Scene::new(binary(), root, target, &format!("{OPTIONS} {options}"))
}

/// @brief Cuts campaigns of each executor and prints from which seed.
///
/// @param name A name that is unique among the tests.
///
/// @param cuts How many times each executor is cut.
///
/// @param budget The executions of a campaign.
fn cut_every_executor(name: &str, cuts: [usize; 3], budget: u32) {
    println!("seed {SEED:#x}");
    for (executor, cuts) in EXECUTORS.into_iter().zip(cuts) {
        let mut rng = Rng::from_seed(SEED);
        let scene = scene(
            &format!("{name}-{executor}"),
            &format!("--executor {executor} --checkpoint-every 40"),
        );
        let done = cut_again_and_again(&scene, &format!("--budget {budget}x"), cuts, &mut rng);
        assert_eq!(done.cuts, cuts, "{executor}");
        println!("{executor}: {done:?}");
        scene.remove();
    }
}

#[test]
fn a_few_cuts_change_nothing() {
    cut_every_executor("few", [2, 2, 2], 200);
}

#[test]
fn a_few_cuts_change_nothing_in_namespaces() {
    if promised() {
        cut_every_executor("few-namespaces", [2, 2, 2], 200);
    }
}

#[test]
#[ignore = "it needs minutes, with a job of its own in CI"]
fn a_hundred_cuts_change_nothing() {
    cut_every_executor("hundred", [34, 33, 33], 2500);
}

#[test]
#[ignore = "it needs minutes, with a job of its own in CI"]
fn a_hundred_cuts_change_nothing_in_namespaces() {
    if promised() {
        cut_every_executor("hundred-namespaces", [34, 33, 33], 2500);
    }
}

/// @brief Copies a directory.
///
/// @param from The directory.
///
/// @param to Its copy. What is there is removed.
fn copy(from: &Path, to: &Path) {
    let _ = fs::remove_dir_all(to);
    let status = Command::new("cp").arg("-r").arg(from).arg(to).status();
    assert!(status.unwrap().success());
}

/// @brief Lets a campaign end itself at a step of its writing, and goes on with it.
///
/// @param scene The campaign.
///
/// @param command The command that is cut.
///
/// @param out Its output directory.
///
/// @param more More options.
///
/// @param step The step.
///
/// @param expected What the campaign has to leave.
///
/// @return Whether it was cut. If not, it has fewer steps.
fn cut_at_step(
    scene: &Scene,
    mut command: Command,
    out: &Path,
    more: &str,
    step: u32,
    expected: &Tree,
) -> bool {
    command.env(DIE_AT_STEP, step.to_string());
    let output = finish(command.spawn().unwrap());
    scene.nothing_is_left(&[]);
    if output.status.code() == Some(1) {
        expected.is_the_same(&tree(out));
        return false;
    }
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.signal(), Some(9), "step {step}: {said}");
    let (mut again, _) = scene.go_on(out, more);
    scene.run(&mut again);
    expected.is_the_same(&tree(out));
    true
}

#[test]
#[ignore = "it needs minutes, with a job of its own in CI"]
fn a_cut_between_any_two_steps_of_a_write_changes_nothing() {
    // Without coverage in the sandbox, which is not what this is about.
    let scene = scene("steps", "--executor persistent --budget 90x --sandbox off");
    let more = "--checkpoint-every 30";
    let expected = scene.whole("whole", more);
    let out = scene.path("cut");
    let mut steps = 0;
    while cut_at_step(
        &scene,
        scene.begin(&out, more),
        &out,
        more,
        steps + 1,
        &expected,
    ) {
        steps += 1;
        fs::remove_dir_all(&out).unwrap();
    }
    assert!(steps > 100, "{steps}: is this a build for tests?");

    // The same while a campaign takes back what came after its checkpoint, which here is
    // the one after the seeds: an entry, a finding and lines of the log.
    let start = scene.path("start");
    for step in (1..=steps).rev() {
        let _ = fs::remove_dir_all(&start);
        let mut command = scene.begin(&start, "--checkpoint-every 9999");
        command.env(DIE_AT_STEP, step.to_string());
        let output = finish(command.spawn().unwrap());
        scene.nothing_is_left(&[]);
        assert!(step > 1, "it never had something to take back");
        if output.status.signal() != Some(9) {
            continue;
        }
        copy(&start, &out);
        scene.run(&mut scene.resume(&out, more));
        let log = fs::read_to_string(out.join("events.jsonl")).unwrap();
        let line = log.lines().find(|line| line.contains("\"resumed\""));
        let line = line.expect("it says that it goes on");
        if !line.contains("{\"entries\":0") && !line.contains("\"findings\":0") {
            println!("{line}");
            break;
        }
    }
    let mut resumes = 0;
    loop {
        copy(&start, &out);
        let command = scene.resume(&out, more);
        if !cut_at_step(&scene, command, &out, more, resumes + 1, &expected) {
            break;
        }
        resumes += 1;
    }
    assert!(resumes > 30, "{resumes}");
    println!("{steps} steps of a campaign and {resumes} of one that goes on");
    scene.remove();
}

/// @brief Writes a command for a shell.
///
/// @param command The command.
///
/// @return Its words, each one in quotes.
fn quoted(command: &Command) -> String {
    let words = std::iter::once(command.get_program()).chain(command.get_args());
    let words = words.map(|word| {
        let word = word.to_str().unwrap();
        assert!(!word.contains('\''), "{word}");
        format!("'{word}'")
    });
    words.collect::<Vec<_>>().join(" ")
}

/// @brief The size of the file system that gets full, in KiB.
const DISK: u32 = 8192;

/// @brief Runs a campaign on a file system that is too small, makes room, and goes on.
///
/// @param scene The campaign.
///
/// @param size How many KiB the campaign has at first.
///
/// @param more More options.
///
/// @return The exit code of the first part, what it said, and whether it had a checkpoint.
fn on_a_small_disk(scene: &Scene, size: u32, more: &str) -> (i32, String, bool) {
    let disk = scene.path("disk");
    fs::create_dir_all(&disk).unwrap();
    let (out, full, copy) = (disk.join("out"), scene.path("full"), scene.path("copy"));
    for path in [&full, &copy] {
        let _ = fs::remove_dir_all(path);
    }
    // The file system is gone with its namespace, so all of it is one script. Another file
    // takes the rest of it, and is removed to make room.
    let script = format!(
        "export LIBMOUNT_FORCE_MOUNT2=always\n\
         mount -t tmpfs -o size={DISK}k tmpfs '{disk}' || exit 99\n\
         head -c {rest}k /dev/zero >'{disk}/rest' || exit 98\n\
         {begin} >/dev/null; code=$?\n\
         cp -r '{out}' '{full}'\n\
         rm '{disk}/rest'\n\
         if [ -e '{out}/splicefuzz/checkpoint' ]; then {resume} >/dev/null; again=$?\n\
         else {resume} >/dev/null 2>&1; [ $? = 2 ] || exit 97\n\
         rm -rf '{out}'; {begin} >/dev/null; again=$?; fi\n\
         cp -r '{out}' '{copy}'; echo \"$code $again\"\n",
        rest = DISK - size,
        disk = disk.display(),
        out = out.display(),
        full = full.display(),
        copy = copy.display(),
        begin = quoted(&scene.begin(&out, more)),
        resume = quoted(&scene.resume(&out, more)),
    );
    let child = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let output = finish(child.unwrap());
    scene.nothing_is_left(&[]);
    let said = String::from_utf8(output.stderr).unwrap();
    let codes = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{size}: {codes}{said}");
    let (first, again) = codes.trim_end().split_once(' ').unwrap();
    assert_eq!(again, "1", "{size}: {said}");
    let has_checkpoint = full.join("splicefuzz/checkpoint").exists();
    (first.parse().unwrap(), said, has_checkpoint)
}

#[test]
#[ignore = "it needs minutes, with a job of its own in CI"]
fn a_disk_that_is_full_is_an_error_and_the_campaign_goes_on_in_namespaces() {
    if !promised() {
        return;
    }
    let scene = scene("disk", "--executor persistent --checkpoint-every 50");
    let more = "--budget 1500x";
    let expected = scene.whole("whole", more);
    let (mut full, mut resumed) = (0, 0);
    for size in (24..400).step_by(20) {
        let (code, said, has_checkpoint) = on_a_small_disk(&scene, size, more);
        expected.is_the_same(&tree(&scene.path("copy")));
        if code == 1 {
            // From here on it fits.
            break;
        }
        assert_eq!(code, 4, "{size}: {said}");
        assert!(said.contains("No space left on device"), "{size}: {said}");
        full += 1;
        resumed += u32::from(has_checkpoint);
        // Every input that has its name is whole.
        for folder in ["queue", "crashes"] {
            let Ok(inputs) = fs::read_dir(scene.path("full/out").join(folder)) else {
                continue;
            };
            for input in inputs {
                let path = input.unwrap().path();
                if path
                    .file_name()
                    .unwrap()
                    .as_encoded_bytes()
                    .starts_with(b".")
                {
                    continue;
                }
                let whole = scene.path("whole").join(folder);
                let whole = fs::read(whole.join(path.file_name().unwrap())).unwrap();
                assert_eq!(fs::read(&path).unwrap(), whole, "{size}");
            }
        }
    }
    println!("{full} sizes were too small, and {resumed} of them went on");
    assert!(full > 3 && resumed > 1, "{full} {resumed}");
    scene.remove();
}

/// @brief Lets somebody kill processes of the target while the campaign is cut and goes on.
///
/// @param name A name that is unique among the tests.
///
/// @param executor The executor.
///
/// @param stranger Who is killed.
fn killed_from_outside(name: &str, executor: &str, stranger: Stranger) {
    let scene = scene(
        name,
        &format!("--executor {executor} --checkpoint-every 50"),
    );
    let more = "--budget 3000x";
    let expected = scene.whole("whole", more);
    let out = scene.path("cut");
    let mut rng = Rng::from_seed(SEED);
    let mut kills = 0;
    for round in 0..8 {
        let (mut command, _) = scene.go_on(&out, more);
        let mut child = command.spawn().unwrap();
        let was_killed = scene.disturb(&mut child, stranger);
        kills += u32::from(was_killed);
        if round % 2 == 0 {
            // Sometimes the campaign has time to notice, and sometimes not.
            std::thread::sleep(std::time::Duration::from_millis(draw(&mut rng, 100)));
            if !scene.cut(child, Victim::Fuzzer) {
                fs::remove_dir_all(&out).unwrap();
            }
        } else {
            let output = finish(child);
            let said = String::from_utf8_lossy(&output.stderr);
            match output.status.code() {
                Some(1) => {
                    expected.is_the_same(&tree(&out));
                    fs::remove_dir_all(&out).unwrap();
                }
                // Without its launcher nobody knows what the target did.
                Some(4) => assert!(
                    stranger == Stranger::Launcher && said.contains("killed from outside"),
                    "{said}"
                ),
                code => panic!("{code:?}: {said}"),
            }
        }
        scene.nothing_is_left(&[]);
    }
    let (mut command, _) = scene.go_on(&out, more);
    scene.run(&mut command);
    expected.is_the_same(&tree(&out));
    println!("{executor}: {stranger:?} was killed {kills} times");
    assert!(kills > 0, "it was never seen");
    scene.remove();
}

#[test]
#[ignore = "it needs minutes, with a job of its own in CI"]
fn a_forkserver_that_is_killed_before_and_after_a_cut_changes_nothing() {
    for executor in ["forkserver", "persistent"] {
        let name = format!("killed-{executor}");
        killed_from_outside(&name, executor, Stranger::Forkserver);
    }
}

#[test]
#[ignore = "it needs minutes, with a job of its own in CI"]
fn a_launcher_that_is_killed_before_and_after_a_cut_changes_nothing_in_namespaces() {
    if !promised() {
        return;
    }
    for executor in EXECUTORS {
        let name = format!("killed-launcher-{executor}");
        killed_from_outside(&name, executor, Stranger::Launcher);
        if executor != "forkexec" {
            let name = format!("killed-namespaces-{executor}");
            killed_from_outside(&name, executor, Stranger::Forkserver);
        }
    }
}

#[test]
fn a_checkpoint_that_lies_is_refused_and_nothing_is_touched() {
    let scene = scene("lies", "--executor persistent --sandbox off");
    let out = scene.path("out");
    let more = "--budget 60x";
    scene.run(&mut scene.begin(&out, more));
    let expected = tree(&out);
    let checkpoint = out.join("splicefuzz/checkpoint");
    let whole = fs::read(&checkpoint).unwrap();
    let refused = |bytes: &[u8], what: &str| {
        fs::write(&checkpoint, bytes).unwrap();
        let child = scene.resume(&out, more).spawn().unwrap();
        let output = finish(child);
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{what}: {said}");
        let start = "splicefuzz: the checkpoint of the campaign cannot be used: ";
        assert!(said.starts_with(start), "{what}: {said}");
        expected.is_the_same(&tree(&out));
    };
    // The decoder is given every length and every bit in `testing/synthetic`. This is about
    // the whole program: that it says why, and that nothing was removed before.
    for step in 0..60 {
        let len = whole.len() * step / 60;
        refused(&whole[..len], &format!("{len} bytes"));
        let mut changed = whole.clone();
        changed[len] ^= 1 << (step % 8);
        refused(&changed, &format!("another bit in byte {len}"));
    }
    let longer = [&whole[..], b"\0"].concat();
    refused(&longer, "one byte more");
    fs::write(&checkpoint, &whole).unwrap();
    scene.run(&mut scene.resume(&out, more));
    expected.is_the_same(&tree(&out));
    scene.remove();
}
