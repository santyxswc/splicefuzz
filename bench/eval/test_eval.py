#!/usr/bin/env python3
# @file test_eval.py
# @brief Checks what the evaluation computes: its order, its cost, what is a new input,
#        what disturbs a run, how coverage is counted, and what the tables say.
# @details ./dev.sh bench python3 -B bench/eval/test_eval.py
#          It needs clang and no build of a target. bench/test_stats.py has the tests of
#          the statistics.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Checks what the evaluation computes."""

import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent / "cves")]

import campaign  # noqa: E402
import coverage  # noqa: E402
import eval as evaluation  # noqa: E402
import figures  # noqa: E402
import keeper  # noqa: E402
import meter  # noqa: E402
import report  # noqa: E402
import targets  # noqa: E402
from protocol import Protocol, grouped, merge, waves  # noqa: E402

REAL = Protocol(HERE / "protocol.toml")
TRIAL = Protocol(HERE / "trial.toml")
DOCUMENT = HERE.parents[1] / "docs/evaluation.md"


class TheProtocol(unittest.TestCase):
    """What the file has to have."""

    def test_the_cost_is_the_one_that_is_written(self):
        """Targets by fuzzers by repetitions by hours, for each level and together."""
        for protocol in (REAL, TRIAL):
            for name, level in protocol["level"].items():
                self.assertAlmostEqual(protocol.core_hours(name), level["core_hours"], msg=name)
            for part, wanted in (("first", lambda order: order == 1),
                                 ("second", lambda order: order > 1)):
                hours = sum(protocol.core_hours(name) for name, level in protocol["level"].items()
                            if wanted(level["order"]))
                self.assertAlmostEqual(hours, protocol["cost"][part])

    def test_the_goals_have_the_words_of_the_readme(self):
        """They were published before this was measured."""
        readme = (HERE.parents[1] / "README.md").read_text()
        for name, words in REAL["claims"].items():
            if name.startswith("O"):
                self.assertRegex(readme, re.escape(f"| {name}. ") + r"[^|]*\| "
                                 + re.escape(words) + r" \|")

    def test_the_bugs_that_count_are_in_the_bench(self):
        """And three quarters of them, rounded up, are needed."""
        known = {cve for target in REAL["level"]["bugs"]["targets"] for cve in REAL.bugs(target)}
        counted = REAL["claims"]["bugs"]["counted"]
        self.assertLessEqual(set(counted), known)
        self.assertEqual(REAL["claims"]["bugs"]["needed"], -(-3 * len(counted) // 4))

    def test_ours_is_the_first_fuzzer(self):
        """The tables compare the first one of a level with the others."""
        for name in ("main", "bugs"):
            self.assertEqual(REAL["level"][name]["fuzzers"][0], "splicefuzz")

    def test_no_random_seed_is_used_twice(self):
        """Not in two levels, and not in the trial."""
        used = [{run.seed for run in protocol.runs(name)}
                for protocol in (REAL, TRIAL) for name in protocol["level"]]
        self.assertEqual(sum(len(one) for one in used), len(set().union(*used)))

    def test_the_cores_leave_two_to_the_rest(self):
        """The machine has eight, and the harness is not on the ones of the fuzzers."""
        machine = REAL["machine"]
        cores = set(machine["cores"])
        self.assertLessEqual(len(cores), 6)
        both = cores | {core + machine["sibling"] for core in cores}
        self.assertFalse(both & set(machine["harness"]))

    def test_every_source_has_a_checksum(self):
        """And an address that names a commit or a version."""
        sources = [REAL["release"], *(source for target in REAL["target"].values()
                                      for source in target["source"])]
        for source in sources:
            self.assertRegex(source["sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(source["url"], r"/[0-9a-f]{40}[/.]|/v0\.8\.0/")

    def test_libfuzzer_runs_as_in_fuzzbench(self):
        """The flags of its fuzzer.py in their order, and one more that is named."""
        fuzzer = REAL["fuzzer"]["libfuzzer"]
        self.assertEqual(fuzzer["command"][1:], [
            "-print_final_stats=1", "-close_fd_mask=3", "-fork=1", "-ignore_ooms=1",
            "-ignore_timeouts=1", "-ignore_crashes=1", "-entropic=1", "-keep_seed=1",
            "-cross_over_uniform_dist=1", "-entropic_scale_per_exec_time=1", "-detect_leaks=0",
            "-artifact_prefix={out}/crashes/", "-timeout=25"])
        self.assertEqual(fuzzer["target"], ["{out}/corpus", "{seeds}"])

    def test_a_trial_changes_only_what_it_names(self):
        """Its commands and its targets are the ones of the protocol."""
        self.assertTrue(TRIAL.trial)
        self.assertFalse(REAL.trial)
        self.assertNotEqual(TRIAL.digest, REAL.digest)
        for key in ("fuzzer", "target", "build", "statistics", "coverage", "bugs"):
            self.assertEqual(TRIAL[key], REAL[key])

    def test_merge(self):
        """Tables are merged and everything else is replaced."""
        self.assertEqual(merge({"a": {"b": 1, "c": [1, 2]}, "d": 3}, {"a": {"c": [4]}}),
                         {"a": {"b": 1, "c": [4]}, "d": 3})


class TheOrder(unittest.TestCase):
    """The order of the runs."""

    def test_every_run_is_there_once(self):
        """200 of them in the main table."""
        runs = REAL.runs("main")
        self.assertEqual(len({run.name for run in runs}), 200)

    def test_a_batch_is_whole_before_the_next_one(self):
        """And so are the fuzzers of a target in it."""
        runs = REAL.runs("main")
        self.assertEqual([run.repetition for run in runs], sorted(run.repetition for run in runs))
        for first in range(0, len(runs), 4):
            group = runs[first:first + 4]
            self.assertEqual(len({(run.target, run.repetition, run.seed) for run in group}), 1)
            self.assertEqual({run.fuzzer for run in group},
                             set(REAL["level"]["main"]["fuzzers"]))

    def test_it_is_not_the_same_in_every_batch(self):
        """No fuzzer is always the first."""
        runs = REAL.runs("main")
        self.assertGreater(len({run.fuzzer for run in runs[::4]}), 1)
        self.assertGreater(len({run.target for run in runs[::20]}), 1)

    def test_it_is_this_one(self):
        """The order is a part of the protocol, so a change in how it is made fails here."""
        self.assertEqual([run.name for run in REAL.runs("main")[:4]], FIRST)


# The first group of the main table, computed with sha256sum.
FIRST = ["libxml2.aflpp-cmplog.01", "libxml2.aflpp.01", "libxml2.splicefuzz.01",
         "libxml2.libfuzzer.01"]


class TheWaves(unittest.TestCase):
    """Which runs are at the same time."""

    def split(self, level, cores):
        """Returns the groups that are in more than one wave, and the waves."""
        found = waves(REAL.runs(level), cores, REAL.pair)
        where = {run: number for number, wave in enumerate(found) for run in wave}
        self.assertEqual(sorted(run.name for run in where),
                         sorted(run.name for run in REAL.runs(level)))
        self.assertLessEqual(max(map(len, found)), cores)
        return [group for group in grouped(REAL.runs(level))
                if len({where[run] for run in group}) > 1], found, where

    def test_the_protocol_and_the_document_have_the_real_number(self):
        """17 of the 50 groups of the main table are split, and no other level has one."""
        split, found, _ = self.split("main", 6)
        self.assertEqual((len(split), len(found)), (17, 34))
        for path in (HERE / "protocol.toml", DOCUMENT):
            self.assertTrue("17 of the 50 groups" in path.read_text(), path.name)
        for name in REAL["level"]:
            if name != "main":
                self.assertEqual(self.split(name, 6)[0], [], name)

    def test_the_two_of_the_claim_are_always_neighbours(self):
        """On any number of cores from two on, and the other two are in the next wave."""
        for cores in range(2, 7):
            split, _, where = self.split("main", cores)
            for group in split:
                pair = {where[run] for run in group if run.fuzzer in REAL.pair}
                rest = {where[run] for run in group if run.fuzzer not in REAL.pair}
                self.assertEqual(len(pair), 1)
                self.assertEqual(rest, {pair.pop() + 1})

    def test_a_group_without_the_pair_is_not_split(self):
        """The level cmp has two fuzzers, and only one of them is in the claim."""
        self.assertEqual(self.split("cmp", 3)[0], [])

    def test_one_core_is_enough(self):
        """Then nothing is at the same time."""
        self.assertEqual({len(wave) for wave in self.split("main", 1)[1]}, {1})


class TheCorpus(unittest.TestCase):
    """What is kept of the directory of a fuzzer."""

    def setUp(self):
        self.place = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(self.place.cleanup)
        self.directory = Path(self.place.name) / "queue"
        self.links = Path(self.place.name) / "links"
        self.links.mkdir()

    def corpus(self, *known):
        """Returns a corpus of the directory, which is made."""
        self.directory.mkdir()
        return keeper.Corpus(self.directory, self.links, known)

    def new(self, corpus):
        """Returns the new contents after a look."""
        corpus.look()
        return sorted(corpus.new().values())

    def test_a_directory_that_is_not_there_yet(self):
        """A fuzzer makes it after its start."""
        self.assertEqual(self.new(keeper.Corpus(self.directory, self.links)), [])

    def test_each_content_comes_once(self):
        """Not again in the next look, nor under another name, nor if it is a seed."""
        corpus = self.corpus(targets.sha256(b"seed"))
        (self.directory / "a").write_bytes(b"seed")
        (self.directory / "b").write_bytes(b"one")
        (self.directory / "c").write_bytes(b"one")
        self.assertEqual(self.new(corpus), [b"one"])
        (self.directory / "d").write_bytes(b"two")
        self.assertEqual(self.new(corpus), [b"two"])
        self.assertEqual(self.new(corpus), [])

    def test_what_is_removed_between_two_states_counts(self):
        """libFuzzer removes an input when it has a smaller one."""
        corpus = self.corpus()
        (self.directory / "long").write_bytes(b"long one")
        corpus.look()
        (self.directory / "long").unlink()
        (self.directory / "short").write_bytes(b"short")
        corpus.look()
        self.assertEqual(sorted(corpus.new().values()), [b"long one", b"short"])
        corpus.look()
        self.assertEqual((corpus.removed, len(list(self.links.iterdir()))), (1, 1))

    def test_what_is_replaced_between_two_states_counts(self):
        """AFL++ removes a file and writes a shorter one under the same name."""
        corpus = self.corpus()
        entry = self.directory / "id:000000"
        for content in (b"longest", b"longer", b"long"):
            entry.unlink(missing_ok=True)
            entry.write_bytes(content)
            corpus.look()
        self.assertEqual(sorted(corpus.new().values()), [b"long", b"longer", b"longest"])

    def test_a_file_that_is_not_whole_yet(self):
        """Its second name has what is written after the look."""
        corpus = self.corpus()
        with open(self.directory / "a", "wb", buffering=0) as writer:
            writer.write(b"ha")
            corpus.look()
            writer.write(b"lf")
        self.assertEqual(list(corpus.new().values()), [b"half"])

    def test_two_names_of_one_file(self):
        """It is one input."""
        corpus = self.corpus()
        (self.directory / "a").write_bytes(b"one")
        os.link(self.directory / "a", self.directory / "b")
        corpus.look()
        self.assertEqual((len(corpus.new()), len(list(self.links.iterdir()))), (1, 1))

    def test_what_is_no_input_is_left_out(self):
        """Directories, links and files that are being written."""
        corpus = self.corpus()
        (self.directory / ".state").mkdir()
        (self.directory / ".splicefuzz-tmp-1").write_bytes(b"half")
        (self.directory / "link").symlink_to("/etc/hostname")
        self.assertEqual(self.new(corpus), [])

    def contents(self, path):
        """Reads an archive."""
        with tarfile.open(path) as archive:
            return {entry.name: archive.extractfile(entry).read() for entry in archive}

    def test_a_pack_gives_back_what_went_in(self):
        """Each content under its hash."""
        contents = {targets.sha256(one): one for one in (b"one", b"", b"\0" * 5000)}
        path = Path(self.place.name) / "state.tar.xz"
        keeper.pack(path, contents)
        self.assertEqual(self.contents(path), contents)

    def test_the_thread_takes_states_and_a_last_one(self):
        """What is saved just before the end is in the last one."""
        corpus = self.corpus()
        rules = {"states": {"every": 1.2, "look": 0.05}, "machine": {"spare": 0}}
        thread = keeper.Keeper(rules, corpus, Path(self.place.name), self.links,
                               time.monotonic())
        (self.directory / "a").write_bytes(b"one")
        thread.start()
        time.sleep(1.4)
        (self.directory / "b").write_bytes(b"two")
        thread.last_look()
        (self.directory / "c").write_bytes(b"late")
        thread.finish()
        thread.check()
        record = thread.record()
        self.assertEqual([state["new"] for state in record["states"]], [1, 1])
        self.assertGreater(record["corpus_looks"]["times"], 3)
        self.assertEqual(list(self.contents(Path(self.place.name) / "state-002.tar.xz").values()),
                         [b"two"])

    def test_no_room_is_seen_at_a_look(self):
        """And not at the next state."""
        rules = {"states": {"every": 900, "look": 0.01}, "machine": {"spare": 1 << 40}}
        thread = keeper.Keeper(rules, self.corpus(), Path(self.place.name), self.links,
                               time.monotonic())
        thread.start()
        thread.join(10)
        with self.assertRaises(keeper.Full):
            thread.check()

    def test_a_file_that_is_written_again_keeps_its_first_time(self):
        """libFuzzer does that with an input that crashes again."""
        self.directory.mkdir()
        path = self.directory / "crash-0a"
        before = time.time()
        path.write_bytes(b"one")
        time.sleep(0.3)
        path.write_bytes(b"one")
        self.assertAlmostEqual(keeper.born(path), before, delta=0.1)
        self.assertGreater(path.stat().st_mtime, keeper.born(path) + 0.2)
        with self.assertRaises(FileNotFoundError):
            keeper.born(self.directory / "none")

    def test_what_a_job_found_is_in_a_state_before_the_job_ends(self):
        """It counts once, and its end is not a removal from the corpus."""
        self.directory.mkdir()
        job = Path(self.place.name) / "tmp/libFuzzerTemp.FuzzWithFork7.dir/C3"
        job.mkdir(parents=True)
        corpus = keeper.Corpus(self.directory, self.links, (),
                               (Path(self.place.name), REAL["fuzzer"]["libfuzzer"]["unfinished"]))
        (job / "0a").write_bytes(b"one")
        (job.parent / "3.log").write_bytes(b"not an input")
        corpus.look()
        self.assertEqual(corpus.new(), {})
        corpus.look(True)
        self.assertEqual(list(corpus.new().values()), [b"one"])
        (self.directory / "0a").write_bytes(b"one")
        (job / "0a").unlink()
        corpus.look(True)
        self.assertEqual(corpus.new(), {})
        self.assertEqual((corpus.removed, len(corpus.names)), (0, 1))

    def test_crashes_are_kept_up_to_a_limit(self):
        """Each content once, the first ones first. The count has all of them."""
        self.directory.mkdir()
        for number, content in enumerate((b"aaaa", b"aaaa", b"bbbb", b"cccc", b"d")):
            path = self.directory / f"crash-{9 - number}"
            path.write_bytes(content)
            # The clock of a file has steps of a few milliseconds.
            time.sleep(0.02)
        (self.directory / "README.txt").write_bytes(b"of AFL++")
        (self.directory / "slow-unit-1").write_bytes(b"ended")
        archive = Path(self.place.name) / "crashes.tar.xz"
        paths = keeper.crash_files([self.directory, self.directory / "none"])
        self.assertEqual(keeper.keep_crashes(paths, archive, 9),
                         {"files": 5, "kept": 3, "bytes": 9})
        self.assertEqual(sorted(self.contents(archive).values()), [b"aaaa", b"bbbb", b"d"])


class TheLog(unittest.TestCase):
    """What a fuzzer writes to its output."""

    def test_a_long_one_is_cut_and_the_writer_goes_on(self):
        """Its start and its end are kept, and the file does not grow."""
        with tempfile.TemporaryDirectory() as name:
            path, kept = Path(name) / "log", Path(name) / "kept"
            log = campaign.Log(path)
            with open(path, "ab", buffering=0) as writer:
                writer.write(b"first" + b"x" * campaign.LOG_LIMIT)
                log.cut()
                self.assertEqual(path.stat().st_size, 0)
                writer.write(b"y" * (campaign.LOG_LIMIT + 1))
                log.cut()
                writer.write(b"last")
                log.cut()
            self.assertEqual(path.read_bytes(), b"last")
            log.keep(kept)
            found = kept.read_bytes()
            self.assertTrue(found.startswith(b"firstx") and found.endswith(b"\n[...]\nlast"))
            self.assertEqual(len(found), campaign.LOG_START + 11)

    def test_a_short_one_is_kept_whole(self):
        """Nothing is cut."""
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "log"
            path.write_bytes(b"all")
            log = campaign.Log(path)
            log.cut()
            log.keep(Path(name) / "kept")
            self.assertEqual((Path(name) / "kept").read_bytes(), b"all")


class Executions(unittest.TestCase):
    """What each fuzzer says about how many inputs it ran."""

    def setUp(self):
        place = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(place.cleanup)
        self.out = Path(place.name)
        self.log = self.out / "log"
        self.log.write_text("")

    def test_splicefuzz(self):
        """The last whole line of its log that has them."""
        (self.out / "campaign").mkdir()
        (self.out / "campaign/events.jsonl").write_text(
            '{"event":"resumed","executions":3}\n{"event":"progress","executions":70}\n'
            '{"event":"entry_added","execution":71}\n{"event":"progress","execu')
        self.assertEqual(campaign.executions("splicefuzz-cmp", self.out, self.log), 70)

    def test_aflpp(self):
        """Its statistics."""
        (self.out / "campaign/default").mkdir(parents=True)
        (self.out / "campaign/default/fuzzer_stats").write_text(
            "run_time          : 60\nexecs_done        : 1234\nexecs_per_sec     : 20.5\n")
        self.assertEqual(campaign.executions("aflpp", self.out, self.log), 1234)

    def test_libfuzzer(self):
        """The jobs that ended, and what the one that runs has written until now. The log of
        one that ended is still there while its inputs are looked through."""
        jobs = self.out / "tmp/libFuzzerTemp.FuzzWithFork7.dir"
        jobs.mkdir(parents=True)
        (jobs / "1.log").write_text("#2\tINITED cov: 2\n#1024\tpulse  cov: 3\n")
        self.assertEqual(campaign.executions("libfuzzer", self.out, self.log), 1024)
        self.log.write_text("#1500: cov: 9 ft: 9 corp: 2 exec/s: 750 oom/timeout/crash: 0/0/0 "
                            "time: 2s job: 1 dft_time: 0\nstat::number_of_executed_units: 0\n")
        self.assertEqual(campaign.executions("libfuzzer", self.out, self.log), 1500)
        (jobs / "2.log").write_text("#256\tpulse  cov: 3\n")
        self.assertEqual(campaign.executions("libfuzzer", self.out, self.log), 1756)

    def test_nothing_was_written(self):
        """A fuzzer that did not start."""
        for build in ("splicefuzz", "aflpp", "libfuzzer"):
            self.assertIsNone(campaign.executions(build, self.out, self.log))


def running(seconds, busy, own, sibling=0.0, full=0, throttled=0):
    """Returns a reading of the meter for core 2."""
    return {"time": seconds, "busy": {2: busy, 10: sibling}, "own": own,
            "pressure": {"cpu_some": 0, "memory_full": full, "io_some": 0},
            "throttled": throttled}


class TheMeter(unittest.TestCase):
    """What the machine did besides the fuzzer."""

    def test_the_kernel_tells_what_a_cpu_did(self):
        """Idle time and the wait for a disk are not work, and guests are in user."""
        text = "cpu  9 9 9 9 9 9 9 9 9 9\ncpu2 100 10 50 9999 7777 5 5 30 100 0\nintr 5\n"
        self.assertEqual(meter.busy(text), {2: 200 / meter.TICKS})

    def test_a_process_with_a_strange_name(self):
        """The name can have parentheses and spaces."""
        text = "7 (a) b (c)) S 5 7 7 0 -1 0 1 2 3 4 100 50 30 20 20 0 1 0\n"
        self.assertEqual(meter.read_process(text), (5, 200 / meter.TICKS))

    def test_what_a_fuzzer_started_is_its_own(self):
        """Children of children too, and nothing else."""
        processes = {1: (0, 50.0), 10: (1, 1.0), 11: (10, 2.0), 12: (11, 4.0), 20: (1, 8.0)}
        self.assertEqual(meter.used_by(10, processes), 7.0)
        self.assertEqual(meter.used_by(99, processes), 0.0)

    def test_shares(self):
        """In 100 seconds: 95 busy, of which 80 are ours."""
        look = meter.shares(running(0, 10, 0), running(100, 105, 80, 30, 2_000_000, 3_000_000), 2, 10)
        self.assertEqual((look["own"], look["others"], look["sibling"], look["memory_full"],
                          look["throttled"]), (0.8, 0.15, 0.3, 0.02, 0.03))

    def test_a_clock_that_rounds_is_no_other_program(self):
        """What a CPU did can seem a little less than what its processes used."""
        self.assertEqual(meter.shares(running(0, 0, 0), running(10, 9.9, 10), 2, 10)["others"], 0)

    def test_the_rule_of_the_noise(self):
        """More than a quarter of the time above one of the limits."""
        limits = REAL["noise"]
        calm = {"seconds": 900, "others": 0.05, "sibling": 0.25, "memory_full": 0.01,
                "throttled": 0.01}
        self.assertFalse(meter.disturbed(calm, limits))
        for name in ("others", "sibling", "memory_full", "throttled"):
            self.assertTrue(meter.disturbed({**calm, name: 0.26}, limits))
            self.assertFalse(meter.disturbed({**calm, name: 0.26, "seconds": 59}, limits))
        loud = {**calm, "others": 0.06}
        self.assertFalse(meter.is_noisy([loud, calm, calm, calm], limits))
        self.assertTrue(meter.is_noisy([loud, loud, calm, calm], limits))

    def test_the_container_tells_how_long_it_was_throttled(self):
        """In cpu.stat, and not at all if it has no limit."""
        self.assertEqual(meter.throttled("usage_usec 9\nnr_throttled 3\nthrottled_usec 70\n"), 70)
        self.assertEqual(meter.throttled("usage_usec 9\n"), 0)

    @unittest.skipUnless(Path("/proc/pressure").is_dir(), "a kernel without PSI")
    def test_this_machine_can_be_read(self):
        """The files of the kernel are there, also in the container."""
        one = meter.Meter(0, 0)
        look = one.look(os.getpid())
        self.assertGreater(look["own"], 0)
        self.assertIn("io_full", look)


HARNESS = """
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 0 && data[0] == 'a')
        abort();
    if (size > 0 && data[0] == 'b')
        for (volatile int forever = 1; forever;) {
        }
    if (size > 0 && data[0] == 'c')
        return 0;
    return 0;
}
"""


class TheNeutralProgram(unittest.TestCase):
    """What is counted, on a harness of a few lines."""

    @classmethod
    def setUpClass(cls):
        cls.place = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        cls.addClassCleanup(cls.place.cleanup)
        root = Path(cls.place.name)
        (root / "library").mkdir()
        source = root / "library/harness.c"
        source.write_text(HARNESS)
        flags = REAL["coverage"]["flags"]
        cls.program = root / "target"
        subprocess.run(["clang", *flags, source, HERE / "neutral.c", "-o", cls.program],
                       check=True)
        cls.target = coverage.Target.__new__(coverage.Target)
        cls.target.program = cls.program
        cls.target.library = f"{root}/library/"
        cls.target.outside = []
        cls.target.timeout = 1

    def measure(self, *inputs):
        """Returns the counts of some inputs, and how many crashed and were stopped."""
        with tempfile.TemporaryDirectory() as name:
            place = Path(name)
            paths = []
            for number, data in enumerate(inputs):
                paths.append(place / f"input-{number}")
                paths[-1].write_bytes(data)
            profile = place / "profile"
            crashed, stopped = self.target.add(profile, paths, place / "run",
                                               min(os.sched_getaffinity(0)))
            reached, whole = self.target.measure(profile)
        return reached["branches"], whole["branches"], crashed, stopped

    def test_each_outcome_of_a_condition_is_one(self):
        """Seven conditions, one of them the loop. An empty input takes one side of three."""
        self.assertEqual(self.measure(b""), (3, 14, 0, 0))

    def test_inputs_add_up(self):
        """'z' takes the other side of the three, and one side of three more."""
        self.assertEqual(self.measure(b"z")[0], 6)
        self.assertEqual(self.measure(b"", b"z")[0], 9)

    def test_a_crash_counts_until_it_happens(self):
        """And what comes after it is run too: 'a' takes two sides, and then 'z' five new."""
        self.assertEqual(self.measure(b"a"), (2, 14, 1, 0))
        self.assertEqual(self.measure(b"a", b"a", b"z"), (7, 14, 2, 0))

    def test_an_input_that_does_not_end(self):
        """It is stopped, and what it reached until then counts."""
        self.assertEqual(self.measure(b"b", b"z")[2:], (0, 1))

    def test_it_gives_the_same_again(self):
        """Nothing in it depends on the run."""
        self.assertEqual(self.measure(b"c", b"a", b"z"), self.measure(b"c", b"a", b"z"))

    def test_only_the_library_counts(self):
        """Files next to it, and what the protocol names, do not."""
        def file(name, covered):
            summary = {measure: {"covered": covered, "count": 10} for measure in coverage.MEASURES}
            return {"filename": name, "summary": summary}

        said = {"data": [{"files": [file("/b/library/a.c", 1), file("/b/library/fuzz/x.c", 2),
                                    file("/b/target.cc", 4), file("/b/library/../near.cc", 16),
                                    file("/usr/include/x.h", 8)]}]}
        reached, whole = coverage.count(said, "/b/library/", ["fuzz/"])
        self.assertEqual((reached["branches"], whole["branches"]), (1, 10))
        self.assertEqual(coverage.count(said, "/b/library/", [])[0]["lines"], 3)


CALM = {"seconds": 900, "others": 0.0, "sibling": 0.0, "memory_full": 0.0,
        "throttled": 0.0, "own": 1.0}
LOUD = {**CALM, "others": 0.5}


# What every record has.
MADE = {"harness": "h", "builds": {"b": "r"}, "wave": "2027-01-01T00:00:00Z", "split": False,
        "restarting": 0.0, "saved_limit": None,
        "clocks": {"wall": [5.0, 6.0], "monotonic": [1.0, 2.0]}}


def a_run(target, fuzzer, repetition, end, looks=(CALM,), start=100, **more):
    """Returns a record of a run of coverage, with one state in the middle."""
    points = [{"seconds": at, "inputs": 1, "branches": value, "regions": 1, "lines": 1}
              for at, value in ((0, start), (10800.4, (start + end) // 2), (21600.3, end))]
    return {"target": target, "fuzzer": fuzzer, "repetition": repetition, "seconds": 21600.3,
            "ended": "at the limit", "restarts": 0, "executions": 21600300, "cuts": [],
            "looks": list(looks), "coverage": {"points": points, "harness": "h", "build": "n"},
            "crashes": {"files": 0, "kept": 0, "bytes": 0}, **MADE, **more}


def main_level(ours, theirs, looks=lambda target, repetition: (CALM,), repetitions=10,
               names=("libpng", "libxml2", "lcms", "libjpeg-turbo", "re2")):
    """Returns the main level where splicefuzz reaches one number and the others another."""
    runs = []
    for target in names:
        for repetition in range(1, repetitions + 1):
            for fuzzer in REAL["level"]["main"]["fuzzers"]:
                end = (ours if fuzzer == "splicefuzz" else theirs)(target) + repetition
                runs.append(a_run(target, fuzzer, repetition, end, looks(target, repetition)))
    return report.Level(REAL, "main", runs)


class TheTables(unittest.TestCase):
    """What is said about coverage."""

    def test_better_needs_both(self):
        """The test and the effect."""
        level = main_level(lambda _: 900, lambda _: 1000)
        self.assertEqual(level.verdict(0.9, 0.01), "**better**")
        self.assertEqual(level.verdict(0.1, 0.01), "**worse**")
        self.assertEqual(level.verdict(0.9, 0.2), "no difference shown")
        self.assertEqual(level.verdict(0.6, 0.01), "no difference shown")

    def test_the_correction_is_over_the_whole_table(self):
        """Ten and ten apart have 2 of 184 756 ways, times fifteen comparisons."""
        level = main_level(lambda _: 900, lambda _: 1000)
        found = level.comparisons()
        self.assertEqual(len(found), 15)
        for _, _, effect, p_value in found:
            self.assertEqual(effect, 0)
            self.assertAlmostEqual(p_value, 15 * 2 / 184756)

    def test_the_correction_is_over_what_is_planned(self):
        """With one target of five the p-values are the same as with all of them."""
        level = main_level(lambda _: 900, lambda _: 1000, names=("re2",))
        self.assertEqual([round(one[3], 9) for one in level.comparisons()],
                         [round(15 * 2 / 184756, 9)] * 3)

    def test_part_of_the_runs_is_not_taken_for_all(self):
        """The number of repetitions is in the row, and it stands out."""
        level = main_level(lambda _: 900, lambda _: 1000, repetitions=5)
        self.assertIn("**5 of 10**", report.coverage_table(level))
        self.assertIn("**5 and 5 of 10**", report.comparison_table(level))
        self.assertIn("**5 and 5 and 5 and 5 of 10**", report.coverage_claim(level))
        self.assertIn("not decided: runs are missing", report.coverage_claim(level))

    def test_the_goal_is_met_with_four_of_five(self):
        """And not with three."""
        def ours(bad):
            return lambda target: 700 if target in bad else 900

        self.assertIn("**O2 is met.**",
                      report.coverage_claim(main_level(ours(["re2"]), lambda _: 1000)))
        self.assertIn("**O2 is not met.**",
                      report.coverage_claim(main_level(ours(["re2", "lcms"]), lambda _: 1000)))

    def test_a_goal_with_runs_missing_is_not_decided(self):
        """Four targets of five are there, which would be enough for each answer. What they
        say comes after it. The other fuzzers are not needed."""
        four = ("libpng", "libxml2", "lcms", "libjpeg-turbo")
        for ours, word in ((900, "met"), (700, "not met")):
            level = main_level(lambda _, reached=ours: reached, lambda _: 1000, names=four)
            self.assertIn("**O2 is not decided: runs are missing. The runs so far say that it is "
                          f"{word}.**", report.coverage_claim(level))
            level = main_level(lambda _, reached=ours: reached, lambda _: 1000)
            level.runs = [run for run in level.runs if run["fuzzer"] in REAL.pair]
            self.assertIn(f"**O2 is {word}.**", report.coverage_claim(level))
            # One repetition of one of the two is enough to leave it open.
            level.runs.pop()
            self.assertIn("not decided: runs are missing", report.coverage_claim(level))
        level = main_level(lambda _: 900, lambda _: 1000, names=four[:2])
        self.assertIn("The runs so far do not say it either", report.coverage_claim(level))

    def test_a_group_that_a_stop_split_is_left_out_in_any_level(self):
        """The two of the claim are not in one wave. Only such a level has the text."""
        runs = [a_run("libxml2", fuzzer, repetition, 200 + repetition)
                for fuzzer in ("splicefuzz", "aflpp") for repetition in range(1, 11)]
        level = report.Level(REAL, "disk", runs)
        self.assertNotIn("not whole", report.pieces(REAL, {"disk": level})[0]["disk.comparisons"])
        runs[0]["wave"] = "before"
        text = report.pieces(REAL, {"disk": level})[0]["disk.comparisons"]
        self.assertIn("1 of 10 groups were not whole in one wave", text)
        self.assertIn("| 10 and 10 of 10 |", text)
        self.assertIn("| **9 and 9 of 10** |", text)

    def test_the_ratio_by_hand(self):
        """The medians are 905.5 and 1005.5, and the seeds reach 100 of both."""
        found = report.ratios(main_level(lambda _: 900, lambda _: 1000), "aflpp")["libpng"]
        self.assertAlmostEqual(found["ratio"], 905.5 / 1005.5)
        self.assertAlmostEqual(found["added"], 805.5 / 905.5)
        self.assertLess(found["interval"][0], found["ratio"])
        self.assertGreater(found["interval"][1], found["ratio"])

    def test_noise_leaves_out_whole_groups(self):
        """Every fuzzer loses the same repetitions, and a target with too few is not there."""
        def looks(target, repetition):
            loud = {"libpng": 2, "lcms": 6}.get(target, 0)
            return (LOUD,) if repetition <= loud else (CALM,)

        level = main_level(lambda _: 900, lambda _: 1000, looks)
        self.assertEqual(len(level.noisy()), 8)
        quiet = level.quiet()
        for fuzzer in REAL["level"]["main"]["fuzzers"]:
            self.assertEqual(len(quiet.of("libpng", fuzzer)), 8)
            self.assertEqual(len(quiet.of("lcms", fuzzer)), 0)
        text = report.quiet_text(level)
        self.assertIn("8 of 50 groups are noisy", text)
        self.assertIn("Too few groups are left of `lcms`", text)
        self.assertNotIn("`lcms` | `aflpp`", text)

    def test_a_goal_that_needs_the_noise_is_not_decided(self):
        """It is met with all the runs and not with the quiet ones."""
        self.assertEqual(report.decide(True, True), "met")
        self.assertEqual(report.decide(False, False), "not met")
        self.assertTrue(report.decide(True, False).startswith("not decided"))
        self.assertTrue(report.decide(False, True).startswith("not decided"))
        self.assertTrue(report.decide(None, None).startswith("not decided"))
        self.assertTrue(report.decide(True, None, "x").startswith("not confirmed."))
        self.assertTrue(report.decide(False, None, "x").startswith("not confirmed."))

    def test_a_goal_without_enough_quiet_groups_is_not_confirmed(self):
        """All the runs say met, two targets have four quiet groups, and four are needed."""
        level = main_level(lambda _: 900, lambda _: 1000, lambda target, repetition: (
            LOUD if target in ("re2", "lcms") and repetition <= 6 else CALM,))
        text = report.coverage_claim(level)
        self.assertIn("**O2 is not confirmed. All the runs say that it is met, and 12 of 50 "
                      "groups were noisy", text)
        one = main_level(lambda _: 900, lambda _: 1000, lambda target, repetition: (
            LOUD if target == "re2" and repetition <= 6 else CALM,))
        self.assertIn("**O2 is met.**", report.coverage_claim(one))

    def test_a_fuzzer_that_died_keeps_what_it_had(self):
        """And the table says how many did."""
        run = a_run("re2", "aflpp", 1, 300, ended="died", seconds=7200.0)
        run["coverage"]["points"] = run["coverage"]["points"][:1]
        level = report.Level(REAL, "main", [run])
        self.assertEqual(level.reached(run, 21600), 100)
        self.assertTrue(report.coverage_table(level).endswith("| 1 |\n"))

    def test_the_groups_that_were_split_can_be_left_out(self):
        """Only the comparison with the fuzzers of another wave loses them."""
        level = main_level(lambda _: 900, lambda _: 1000)
        for run in level.runs:
            if run["repetition"] <= 3 and run["fuzzer"] in ("libfuzzer", "aflpp-cmplog"):
                run["wave"] = "later"
        self.assertEqual(len(level.split()), 15)
        self.assertEqual(len(level.neighbours("aflpp").of("re2", "splicefuzz")), 10)
        self.assertEqual(len(level.neighbours("libfuzzer").of("re2", "splicefuzz")), 7)
        text = report.split_text(level)
        self.assertIn("15 of 50 groups were not whole", text)
        self.assertEqual(text.count("**7 and 7 of 10**"), 10)

    def test_clocks_that_do_not_agree_are_named(self):
        """The machine slept, or its time was set."""
        level = main_level(lambda _: 900, lambda _: 1000)
        self.assertEqual(report.clock_text(level), "")
        level.runs[0]["clocks"] = {"wall": [0, 21700], "monotonic": [5, 21605]}
        self.assertIn("`libpng.splicefuzz.01`", report.runs_table(level))

    def test_what_is_not_known_can_leave_it_open(self):
        """Four are needed of five."""
        self.assertIs(report.at_least([True] * 4 + [None], 4), True)
        self.assertIsNone(report.at_least([True] * 3 + [None, False], 4))
        self.assertIs(report.at_least([True] * 2 + [None, False, False], 4), False)

    def test_a_time_in_the_middle(self):
        """A state counts for its time although it is taken a moment later, and a run that
        died keeps what it had."""
        run = a_run("re2", "aflpp", 1, 300)
        level = report.Level(REAL, "main", [run])
        self.assertEqual([level.reached(run, at) for at in (0, 10800, 21600, None)],
                         [100, 200, 300, 300])
        run["coverage"]["points"].pop()
        self.assertEqual(level.reached(run, 21600), 200)

    def test_the_level_of_a_day_has_both_times(self):
        """The columns of 6 and of 24 hours."""
        runs = [a_run(target, fuzzer, repetition, 200 + repetition)
                for target in ("libxml2", "libpng") for fuzzer in ("splicefuzz", "aflpp")
                for repetition in range(1, 11)]
        text = report.hours_table(report.Level(REAL, "day", runs), 21600)
        self.assertIn("Medians at 6 h", text)
        self.assertIn("Medians at 24 h", text)


def a_hunt(target, fuzzer, repetition, found, seconds=3600.0, looks=(CALM,)):
    """Returns a record of a run of the bug bench."""
    return {"target": target, "fuzzer": fuzzer, "repetition": repetition, "seconds": seconds,
            "ended": "at the limit", "restarts": 0, "executions": 10, "cuts": [],
            "looks": list(looks), "found": found, "other_errors": {}, "crash_files": len(found),
            "crashes_left": 0, **MADE}


def bug_level(times):
    """Returns the level of the bugs. `times` gives for a fuzzer, a CVE and a repetition the
    seconds, or None."""
    runs = []
    for target in REAL["level"]["bugs"]["targets"]:
        for fuzzer in REAL["level"]["bugs"]["fuzzers"]:
            for repetition in range(1, 11):
                found = {cve: times(fuzzer, cve, repetition) for cve in REAL.bugs(target)}
                runs.append(a_hunt(target, fuzzer, repetition,
                                   {cve: one for cve, one in found.items() if one is not None}))
    return report.Level(REAL, "bugs", runs)


class TheBugs(unittest.TestCase):
    """What is said about bugs."""

    def test_not_found_is_censored(self):
        """At the limit, also when the fuzzer died before: that is not better."""
        level = report.Level(REAL, "bugs", [
            a_hunt("cjson", "splicefuzz", 1, {"CVE-2019-11835": 5.0}, 5.2),
            a_hunt("cjson", "splicefuzz", 2, {}, 3600.7),
            a_hunt("cjson", "splicefuzz", 3, {}, 40.0)])
        self.assertEqual(report.observations(level, "cjson", "splicefuzz", "CVE-2019-11835"),
                         [(5.0, 1), (3600, 0), (3600, 0)])

    def test_the_median_is_not_alone(self):
        """Four of ten: there is no median, and the mean is restricted to the hour."""
        level = bug_level(lambda fuzzer, cve, repetition: 100.0 if repetition <= 4 else None)
        text = report.bug_table(level)
        self.assertIn(f"| 4 | {report.seconds(0.4 * 100 + 0.6 * 3600)} | not reached |", text)

    def test_faster_and_slower(self):
        """By the sign of the difference, if the test says that there is one."""
        level = bug_level(lambda fuzzer, cve, repetition: {
            "splicefuzz": 100.0, "aflpp": 10.0, "libfuzzer": 1000.0}[fuzzer] + repetition)
        text = report.bug_comparisons(level)
        self.assertEqual(text.count("**slower**"), 9)
        self.assertEqual(text.count("**faster**"), 9)
        self.assertIn("−900 s", text)
        same = bug_level(lambda fuzzer, cve, repetition: 5.0 + repetition)
        self.assertEqual(report.bug_comparisons(same).count("no difference shown"), 18)

    def test_a_trial_without_most_bugs_decides_nothing(self):
        """The ones of targets that it does not have are not known."""
        level = report.Level(TRIAL, "bugs", [a_hunt("md4c", "splicefuzz", 1, {}, 120)])
        self.assertIn("not decided: runs are missing", report.bug_claim(level))

    def test_a_goal_with_a_target_missing_is_not_decided(self):
        """Five of the six CVEs are there, and every one is found or none is."""
        for found, word in ((1.0, "met"), (None, "not met")):
            level = bug_level(lambda fuzzer, cve, repetition, time=found: time)
            level.runs = [run for run in level.runs if run["target"] != "openssl"]
            text = report.bug_claim(level)
            self.assertIn("is not decided: runs are missing. The runs so far say that it is "
                          f"{word}.**", text)
            self.assertIn("**5 of 6** CVEs", text)
            self.assertIn("| CVE-2014-0160 | `openssl` | **0 and 0 of 10** | 0 of 0 | 0 of 0 |  |",
                          text)
        self.assertIn("\n6 of 6 CVEs", report.bug_claim(bug_level(lambda *_: 1.0)))

    def test_a_group_that_a_stop_split_is_left_out(self):
        """The comparison with the one that ran later loses it."""
        level = bug_level(lambda *_: 1.0)
        next(run for run in level.runs if run["fuzzer"] == "aflpp")["wave"] = "later"
        text = report.split_text(level)
        self.assertEqual(text.count("**9 and 9 of 10**"), 1)

    def test_the_goal_needs_five_of_six(self):
        """Each in more than half: six of ten is enough, and five is not. The bugs that do
        not count change nothing."""
        def level(often):
            return bug_level(lambda fuzzer, cve, repetition:
                             1.0 if repetition <= often.get(cve, 6) else None)

        self.assertIn("O3 is met.**", report.bug_claim(level({})))
        self.assertIn("O3 is met.**", report.bug_claim(level({"CVE-2015-8317": 0})))
        self.assertIn("O3 is met.**", report.bug_claim(level(
            {"CVE-2015-8317": 5, "CVE-2016-5180": 0, "CVE-2019-11835": 0})))
        self.assertIn("O3 is not met.**", report.bug_claim(level(
            {"CVE-2015-8317": 5, "CVE-2018-11547": 5})))


class TheFigures(unittest.TestCase):
    """The SVG files."""

    def test_they_are_whole(self):
        """XML that can be read, with a panel for each target or bug."""
        level = main_level(lambda _: 900, lambda _: 1000)
        text = report.curves(level)
        xml.etree.ElementTree.fromstring(text)
        self.assertEqual(text.count("of 10 repetitions"), 5)
        text = report.survivals(bug_level(
            lambda fuzzer, cve, repetition: 0.01 * repetition if repetition < 5 else None))
        xml.etree.ElementTree.fromstring(text)
        self.assertEqual(text.count("CVE-"), 9)

    def test_the_marks_of_an_axis(self):
        """Round, and between the ends."""
        self.assertEqual(figures.ticks(0, 6, 6), [0, 1, 2, 3, 4, 5, 6])
        self.assertEqual(figures.ticks(1234, 1890), [1400, 1600, 1800])
        self.assertEqual(figures.ticks(5, 5), [5])

    def test_labels_do_not_touch(self):
        """And they keep their order."""
        moved = figures.spread_labels([10, 50, 11, 12], 13)
        self.assertEqual(sorted(range(4), key=lambda index: moved[index]), [0, 2, 3, 1])
        ordered = sorted(moved)
        self.assertTrue(all(b - a >= 13 for a, b in zip(ordered, ordered[1:])))

    def test_every_fuzzer_has_a_style(self):
        """A new one would have none."""
        self.assertEqual(set(figures.STYLES), set(REAL["fuzzer"]))


class TheDocument(unittest.TestCase):
    """The places that report fills."""

    def test_there_is_a_place_for_everything(self):
        """For what every level of the protocol makes, and no other place."""
        levels = {"bugs": bug_level(lambda fuzzer, cve, repetition: 1.0)}
        for name, level in REAL["level"].items():
            if level["kind"] == "coverage":
                runs = [a_run(target, fuzzer, repetition, 200)
                        for target in level["targets"] for fuzzer in level["fuzzers"]
                        for repetition in range(1, 11)]
                levels[name] = report.Level(REAL, name, runs)
        texts, drawn = report.pieces(REAL, levels)
        texts.update({f"{name}.figure": "" for name in drawn})
        document = DOCUMENT.read_text()
        self.assertEqual({match.group(2) for match in report.PLACE.finditer(document)},
                         set(texts))
        report.fill(document, texts)

    def test_a_place_is_replaced_and_nothing_else(self):
        """A place that has no level says that it was not measured."""
        text = "a\n<!-- eval: x.y -->\nold\n<!-- end -->\nb\n<!-- eval: z -->\nold\n<!-- end -->\n"
        self.assertEqual(report.fill(text, {"x.y": "new\n"}),
                         "a\n<!-- eval: x.y -->\nnew\n<!-- end -->\nb\n<!-- eval: z -->\n"
                         f"{report.NOT_YET}<!-- end -->\n")
        with self.assertRaises(ValueError):
            report.fill(text, {"other": ""})

    def test_a_trial_does_not_go_into_it(self):
        """It ends before it reads anything."""
        with self.assertRaises(SystemExit):
            report.write(TRIAL, [], DOCUMENT, None)

    def test_records_of_another_protocol_are_refused(self):
        """Also if the file has the right form."""
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "results.json"
            path.write_text(json.dumps({"schema": report.SCHEMA, "sha256": TRIAL.digest,
                                        "level": "main", "runs": []}))
            with self.assertRaises(SystemExit):
                report.load(REAL, [path], True)

    def results(self, directory, name, runs, level="main"):
        """Writes a file of results."""
        path = Path(directory) / name
        path.write_text(json.dumps({"schema": report.SCHEMA, "sha256": REAL.digest,
                                    "level": level, "runs": runs}))
        return path

    def test_two_files_of_a_level_are_refused(self):
        """One would take the place of the other."""
        with tempfile.TemporaryDirectory() as name:
            paths = [self.results(name, one, [a_run("re2", "aflpp", 1, 300)]) for one in "ab"]
            with self.assertRaises(SystemExit):
                report.load(REAL, paths, True)

    def test_records_of_other_scripts_or_builds_are_not_put_together(self):
        """Unless it is asked for, and then the table says it."""
        for change in ({"harness": "other"}, {"builds": {"b": "other"}},
                       {"coverage": {"points": [], "harness": "other", "build": "n"}},
                       {"coverage": {"points": [], "harness": "h", "build": "other"}}):
            runs = [a_run("re2", "aflpp", 1, 300), a_run("re2", "aflpp", 2, 300) | change]
            with tempfile.TemporaryDirectory() as name:
                path = self.results(name, "a", runs)
                with self.assertRaises(SystemExit):
                    report.load(REAL, [path], False)
                _, differences = report.load(REAL, [path], True)
                self.assertEqual(len(differences["main"]), 1)
                self.assertIn("not all made by the same", report.mixed_text(differences["main"]))


class ABugHunt(unittest.TestCase):
    """How the crashes of a run are looked at."""

    def setUp(self):
        place = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(place.cleanup)
        self.directory = Path(place.name)
        self.bugs = campaign.Bugs("md4c", 1000.0, self.directory, 0.01)
        self.replayed = []
        # When each file was made, which cannot be set as its other times.
        self.born = {}
        born = mock.patch.object(campaign, "born", self.born.get)
        born.start()
        self.addCleanup(born.stop)
        for name, value in (("replay", self.replay), ("identify", lambda _, crash: crash["cve"])):
            before = getattr(campaign.cves, name)
            self.addCleanup(setattr, campaign.cves, name, before)
            setattr(campaign.cves, name, value)

    def replay(self, _name, path, _builds):
        """Says what the file says."""
        self.replayed.append(path.name)
        said = path.read_text()
        return {"cve": said if said.startswith("CVE") else None, "error": said, "frames": ["f"]}

    def save(self, name, text, seconds):
        """Writes a crash that a fuzzer saved at a time."""
        (self.directory / name).write_text(text)
        self.born[self.directory / name] = 1000 + seconds

    def test_the_time_is_the_one_of_the_first_file(self):
        """Not of the name, and not of the look."""
        self.save("a", "CVE-2018-11545", 50)
        self.save("b", "CVE-2018-11545", 20)
        self.save("c", "overflow", 30)
        self.save("slow-unit-1", "slow", 5)
        self.bugs.look()
        self.assertEqual(self.bugs.found, {"CVE-2018-11545": 20.0})
        self.assertEqual(self.bugs.others, {"overflow in f": 30.0})
        self.bugs.look()
        self.assertEqual(sorted(self.replayed), ["a", "b", "c"])

    def test_the_thread_ends_with_everything_looked_at(self):
        """Also what is saved after its last look."""
        self.bugs.thread.start()
        for number, cve in enumerate(("CVE-2018-11545", "CVE-2018-11546", "CVE-2018-11547")):
            self.assertFalse(self.bugs.complete())
            self.save(str(number), cve, number)
        self.bugs.finish(True)
        self.assertTrue(self.bugs.complete())

    def test_a_failure_of_the_thread_is_not_lost(self):
        """It ends the run."""
        campaign.cves.identify = None
        self.save("a", "x", 1)
        self.bugs.thread.start()
        self.bugs.thread.join(10)
        with self.assertRaises(TypeError):
            self.bugs.complete()
        with self.assertRaises(TypeError):
            self.bugs.finish(True)


class Waiting(unittest.TestCase):
    """How the harness waits for a fuzzer."""

    def test_the_end_of_the_fuzzer_ends_the_wait(self):
        """It does not take the minute that was asked for."""
        fuzzer = campaign.Fuzzer.__new__(campaign.Fuzzer)
        fuzzer.beginning = False
        with subprocess.Popen(["true"]) as fuzzer.process:
            fuzzer.wait(60)
            self.assertEqual(fuzzer.process.wait(1), 0)


class TheRunner(unittest.TestCase):
    """The harness with fuzzers of a few lines of shell."""

    def setUp(self):
        place = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(place.cleanup)
        self.place = Path(place.name)
        (self.place / "out").mkdir()
        self.program = self.place / "builds/libfuzzer/out/target"
        self.program.parent.mkdir(parents=True)
        (self.program.parent / "seeds").mkdir()

    def fuzzer(self, script, name="libfuzzer"):
        """Returns a fuzzer of the level of the bugs that is this script."""
        self.program.write_text(f"#!/bin/sh\n{script}\n")
        self.program.chmod(0o755)
        core = min(os.sched_getaffinity(0))
        run = next(run for run in REAL.runs("bugs") if run.fuzzer == name)
        return campaign.Fuzzer(REAL, run, core, self.place / "out", self.program,
                               meter.Meter(core, core))

    def test_one_that_ended_by_itself_is_started_again_and_counted(self):
        """Its record has the time from the start of the process until its first job. The
        first start is not one of them."""
        fuzzer = self.fuzzer("sleep 0.3; echo 'INFO: -fork=1: 1 seed inputs, starting to fuzz in x'"
                             "\nsleep 0.2; exit 1")
        with mock.patch.object(campaign, "AT_ONCE", 0.4):
            fuzzer.start()
            limit = time.monotonic() + 20
            while fuzzer.restarts < 2 and time.monotonic() < limit:
                fuzzer.wait(1)
                fuzzer.ended()
            fuzzer.stop(1)
        self.assertEqual(len(fuzzer.starts), 2)
        self.assertTrue(all(0.3 <= one < 0.5 for one in fuzzer.starts), fuzzer.starts)
        record = fuzzer.record()
        self.assertEqual((record["restarts"], record["restarting"]),
                         (2, round(fuzzer.starts[1], 2)))

    def test_a_fuzzer_that_waits_for_a_job_ends_when_it_is_told(self):
        """libFuzzer ignores SIGINT while its job runs, and ends if the job was ended by it."""
        fuzzer = self.fuzzer("trap '' INT; python3 -c 'import signal, time\n"
                             "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
                             "print(\"job\", flush=True)\ntime.sleep(30)'; exit 72")
        fuzzer.start()
        limit = time.monotonic() + 10
        while "job" not in fuzzer.log.path.read_text() and time.monotonic() < limit:
            time.sleep(0.01)
        begin = time.monotonic()
        self.assertTrue(fuzzer.stop(20))
        self.assertLess(time.monotonic() - begin, 5)
        self.assertEqual(fuzzer.record()["exit"], 72)

    def test_its_temporary_files_are_in_the_place_of_the_run(self):
        """Then they count for its room, and are gone with it."""
        fuzzer = self.fuzzer('echo "$TMPDIR" > "$TMPDIR/said"')
        fuzzer.start()
        fuzzer.process.wait(10)
        out = self.place / "out"
        self.assertEqual((out / "tmp/said").read_text().strip(), str(out / "tmp"))

    def test_an_end_at_once_is_a_death(self):
        """It is not started again."""
        fuzzer = self.fuzzer("exit 3")
        fuzzer.start()
        fuzzer.process.wait = None
        limit = time.monotonic() + 20
        while not fuzzer.ended() and time.monotonic() < limit:
            time.sleep(0.01)
        self.assertEqual((fuzzer.record()["exit"], fuzzer.restarts), (3, 0))

    def test_splicefuzz_can_reach_its_limit(self):
        """1000 inputs with one signal, in this level."""
        fuzzer = self.fuzzer("", "splicefuzz")
        crashes = self.place / "out/campaign/crashes"
        crashes.mkdir(parents=True)
        for number in range(999):
            (crashes / f"id:{number:06},sig:06").touch()
        (crashes / "id:000999,sig:11").touch()
        self.assertIs(fuzzer.saved_limit(), False)
        (crashes / "id:001000,sig:06").touch()
        self.assertIs(fuzzer.saved_limit(), True)
        self.assertIsNone(self.fuzzer("").saved_limit())

    def test_no_room_cuts_every_run_of_the_moment_and_says_why(self):
        """And none of them has a result."""
        harness = campaign.Harness(REAL, "main", [2, 3], "h")
        harness.place, harness.live = self.place / "results", self.place / "live"
        first = threading.Event()

        def watch(run, *_):
            """One run finds no room, and the other one is told to stop."""
            if run.fuzzer == "splicefuzz":
                first.wait(10)
                raise keeper.Full("no room")
            first.set()
            harness.stop.wait(10)

        harness._watch = watch  # pylint: disable=protected-access
        harness.place.mkdir()
        wave = [run for run in REAL.runs("main") if run.fuzzer in REAL.pair][:2]
        with mock.patch.object(targets, "recipes", return_value={}):
            harness._wave(wave)  # pylint: disable=protected-access
        harness.note_cuts()
        for run in wave:
            (cut,) = json.loads((harness.place / run.name / "cuts.json").read_text())
            self.assertEqual(cut["why"], "no room")
            self.assertFalse((harness.place / run.name / "result.json").exists())

    def test_a_cut_says_how_long_the_run_had_been(self):
        """A real run of a fuzzer that is a script, which the harness is told to stop."""
        wanted = Protocol(HERE / "protocol.toml")
        wanted["machine"]["spare"] = 0
        run = next(run for run in wanted.runs("main") if run.fuzzer == "libfuzzer")
        program = self.place / run.target / "libfuzzer/out/target"
        (program.parent / "seeds").mkdir(parents=True)
        program.write_text("#!/bin/sh\necho '#5\tINITED cov: 1'; exec sleep 60\n")
        program.chmod(0o755)
        harness = campaign.Harness(wanted, "main", [min(os.sched_getaffinity(0))], "h")
        harness.place, harness.live = self.place / "results", self.place / "live"
        harness.place.mkdir()
        end = threading.Timer(2.5, harness.stop.set)
        end.start()
        (self.place / run.target / "libfuzzer/stamp").write_text("made of this")
        with mock.patch.object(targets, "BUILDS", self.place):
            harness._wave([run])  # pylint: disable=protected-access
        harness.note_cuts()
        (cut,) = json.loads((harness.place / run.name / "cuts.json").read_text())
        self.assertIsNone(harness.failure)
        self.assertEqual(cut["why"], "the harness was stopped")
        self.assertIn(cut["seconds"], (2, 3, 4))

    def finished(self, harness, wave):
        """Does a wave whose runs end at once. Returns their records."""
        with mock.patch.object(targets, "recipes", return_value={"b": "of the stamp"}), \
                mock.patch.object(harness, "_watch", return_value={
                    "ended": "at the limit", "seconds": 1.0, "executions": 1}):
            harness._wave(wave)  # pylint: disable=protected-access
        self.assertIsNone(harness.failure)
        return [json.loads((harness.place / run.name / "result.json").read_text())
                for run in wave]

    def harness(self, level, cores):
        """Returns a harness that writes into the place of the test."""
        harness = campaign.Harness(REAL, level, cores, "of the start")
        harness.place, harness.live = self.place / "results", self.place / "live"
        harness.place.mkdir()
        return harness

    def test_a_pair_that_is_done_in_two_parts_is_split_in_both_records(self):
        """The harness was stopped when one of the two had ended. That one is kept."""
        harness = self.harness("disk", [2, 3])
        first, second = harness.pending()[:2]
        self.assertTrue(self.finished(harness, [first])[0]["split"])
        path = harness.place / first.name / "result.json"
        # As it was written when both had begun together.
        campaign.write_json(path, {**json.loads(path.read_text()), "split": False, "is": "kept"})
        self.assertEqual(harness.pending()[0], second)
        (record,) = self.finished(harness, [second])
        self.assertTrue(record["split"])
        kept = json.loads(path.read_text())
        self.assertEqual((kept["split"], kept["is"]), (True, "kept"))

    def test_a_whole_group_stays_whole(self):
        """And each record has the digest from the start of the command, and the stamps."""
        harness = self.harness("disk", [2, 3])
        for record in self.finished(harness, harness.pending()[:2]):
            self.assertFalse(record["split"])
            self.assertEqual((record["harness"], record["builds"]),
                             ("of the start", {"b": "of the stamp"}))
            self.assertEqual(record["seed"], 6001)

    def test_a_record_of_libfuzzer_has_no_random_seed(self):
        """It was not given any."""
        harness = self.harness("bugs", [2])
        run = next(run for run in harness.pending() if run.fuzzer == "libfuzzer")
        self.assertIsNone(self.finished(harness, [run])[0]["seed"])

    def test_a_build_is_told_by_its_stamp(self):
        """And not by the files that would make it today."""
        for name in ("aflpp", "aflpp-cmplog"):
            (self.place / "re2" / name).mkdir(parents=True)
            (self.place / "re2" / name / "stamp").write_text(f"stamp of {name}")
        (self.place / "md4c").mkdir()
        for name in ("aflpp", "libfuzzer", "splicefuzz"):
            (self.place / "md4c" / name).mkdir()
            (self.place / "md4c" / name / "stamp").write_text(f"stamp of {name}")
        with mock.patch.object(targets, "BUILDS", self.place), \
                mock.patch.object(targets, "BUG_BUILDS", self.place):
            self.assertEqual(targets.recipes(REAL, "main", "re2", "aflpp-cmplog"),
                             {name: f"stamp of {name}" for name in ("aflpp", "aflpp-cmplog")})
            self.assertEqual(targets.recipes(REAL, "bugs", "md4c", "splicefuzz"), {
                name: f"stamp of {name}" for name in ("splicefuzz", "libfuzzer", "aflpp")})

    def test_scripts_that_changed_meanwhile_are_said(self):
        """And nothing is said if they did not."""
        for digest, said in ((targets.harness_digest(), ""), ("0a", "0a")):
            with mock.patch("sys.stderr", io.StringIO()) as output:
                evaluation.say_if_changed(digest)
            self.assertEqual(bool(output.getvalue()), bool(said))
            self.assertIn(said, output.getvalue())

    def test_the_digest_of_the_harness_is_of_what_makes_records(self):
        """A path of this machine is not in it, so another checkout has the same."""
        self.assertRegex(targets.harness_digest(), "^[0-9a-f]{64}$")
        self.assertEqual(targets.harness_digest(), targets.harness_digest())


class Cuts(unittest.TestCase):
    """What happens to a run that did not end."""

    def test_it_is_done_again_first_and_marked(self):
        """Its record of the cut is kept, and the ones with a result are not done again."""
        with tempfile.TemporaryDirectory() as name:
            harness = campaign.Harness(REAL, "main", [2], "h")
            harness.place = Path(name)
            planned = REAL.runs("main")
            for run in planned[:7]:
                (harness.place / run.name).mkdir()
            (harness.place / planned[0].name / "result.json").write_text("{}")
            cut = harness.place / planned[5].name
            campaign.write_json(cut / "running.json", {"begin": "x", "core": 2, "seconds": 900})
            harness.note_cuts()
            self.assertFalse((cut / "running.json").exists())
            self.assertEqual(json.loads((cut / "cuts.json").read_text())[0],
                             {"why": "the harness was killed", "begin": "x", "core": 2,
                              "seconds": 900})
            left = harness.pending()
            # The whole group of the one that was cut comes first.
            self.assertEqual(left[0:4], planned[4:8])
            self.assertEqual(left[4:], [*planned[1:4], *planned[8:]])
            self.assertEqual({run.repetition for run in harness.pending([2])}, {2})


if __name__ == "__main__":
    unittest.main()
