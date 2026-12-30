#!/usr/bin/env python3
# @file test_roadblocks.py
# @brief Checks the protocol of the roadblocks, what is read from each fuzzer, the program
#        that libFuzzer gets, and that the document has what the results say.
# @details ./dev.sh bench python3 -B bench/roadblocks/test_roadblocks.py
#          It compiles the programs, and runs no campaign.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Checks the scripts that run AFL++ and libFuzzer on the roadblocks."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import roadblocks
from roadblocks import Protocol, WITH, WITHOUT

DOCUMENT = roadblocks.HERE.parents[1] / "docs/roadblocks.md"
RESULTS = sorted(path for path in (roadblocks.HERE / "results").glob("*.json")
                 if not path.stem.endswith("-looks"))


class TheProtocol(unittest.TestCase):
    """What the file has to have."""

    def setUp(self):
        self.protocol = Protocol()

    def test_the_programs_and_budgets_are_the_ones_of_the_manifest(self):
        """The budgets were there before, and are not chosen here."""
        budgets = {name: one["budget"] for name, one in self.protocol.programs.items()}
        self.assertEqual(budgets, {name: one["budget"]
                                   for name, one in self.protocol.manifest.items()})

    def test_every_cell_has_an_expectation(self):
        """Eleven programs and one dictionary, for each fuzzer."""
        cells = self.protocol.cells()
        self.assertEqual(len(cells), 12 * len(self.protocol.fuzzers))
        campaigns = len(self.protocol.data["campaigns"]["seeds"])
        for cell in cells:
            expected = self.protocol.expected(cell)
            low, high = expected["solved"]
            self.assertTrue(0 <= low <= high <= campaigns, cell)
            # Half of the campaigns only need a number if half of them get through.
            self.assertFalse("half" in expected and high <= campaigns / 2, cell)

    def test_a_trial_has_other_seeds(self):
        """What was seen before is not a part of the result."""
        data = self.protocol.data
        self.assertFalse(set(data["trial"]["seeds"]) & set(data["campaigns"]["seeds"]))

    def test_the_campaigns_take_turns_and_go_on(self):
        """Every cell has a seed before any has the next, and what is there is not done again."""
        cells = self.protocol.cells()
        work = roadblocks.planned(self.protocol, [1, 2], [], set())
        self.assertEqual([seed for _, seed in work], [1] * len(cells) + [2] * len(cells))
        self.assertEqual(roadblocks.planned(self.protocol, [1, 2], [], set(work[:-1])), work[-1:])

    def test_a_command(self):
        """The dictionary is only given where the cell has it."""
        out = Path("/out")
        command, _ = roadblocks.command_of(self.protocol, ("whole-word", "aflpp", WITH), 7, out)
        self.assertEqual(command[command.index("-E") + 1], "100000")
        self.assertEqual(command[command.index("-s") + 1], "7")
        self.assertIn("-x", command)
        command, _ = roadblocks.command_of(self.protocol, ("whole-word", "libfuzzer", WITHOUT), 7,
                                           out)
        self.assertIn("-runs=100000", command)
        self.assertFalse(any(part.startswith("-dict") for part in command))


class Reading(unittest.TestCase):
    """What each fuzzer leaves."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name)
        (self.out / "crashes").mkdir()

    def aflpp(self, *crashes):
        """Makes the output of afl-fuzz with these crashes, and reads it."""
        place = self.out / "campaign/default"
        (place / "crashes").mkdir(parents=True)
        (place / "fuzzer_stats").write_text("execs_done        : 1070\ncorpus_count      : 3\n")
        for name in ("README.txt", *crashes):
            (place / "crashes" / name).write_text("x")
        return roadblocks.read_aflpp(self.out)

    def test_aflpp(self):
        """The first crash is the one with the fewest executions."""
        found = self.aflpp("id:000001,sig:11,src:000000,time:9,execs:900,op:havoc,rep:2",
                           "id:000000,sig:11,src:000000,time:4,execs:41,op:its,pos:0")
        self.assertEqual((found["first"], found["how"], found["executions"], found["entries"]),
                         (41, "its,pos:0", 1070, 3))

    def test_aflpp_without_a_crash(self):
        """The file that explains the directory is no crash."""
        self.assertIsNone(self.aflpp()["first"])

    def libfuzzer(self, log, *crashes):
        """Makes the output of libFuzzer, and reads it."""
        (self.out / "log").write_text(log)
        for name in crashes:
            (self.out / "crashes" / name).write_text("x")
        return roadblocks.read_libfuzzer(self.out)

    def test_libfuzzer(self):
        """The changes of the last input come without the words that they wrote."""
        found = self.libfuzzer(
            "#2\tINITED cov: 2 ft: 2 corp: 1/8b exec/s: 0 rss: 27Mb\n"
            'MS: 2 ChangeBit-CMP- DE: "SPLICED!"-; base unit: adc8\n'
            "stat::number_of_executed_units: 1594\n", "crash-12")
        self.assertEqual((found["first"], found["how"], found["entries"]),
                         (1594, "ChangeBit-CMP", 1))

    def test_libfuzzer_without_a_crash(self):
        """The number of executions is the budget then."""
        found = self.libfuzzer("#2\tINITED cov: 2 ft: 2 corp: 1/8b exec/s: 0\n"
                               "stat::number_of_executed_units: 20000\n")
        self.assertEqual((found["first"], found["executions"]), (None, 20000))

    def test_libfuzzer_without_coverage_is_an_error(self):
        """A program that was built wrong would look like an obstacle."""
        with self.assertRaises(RuntimeError):
            self.libfuzzer("WARNING: no interesting inputs were found so far.\n"
                           "stat::number_of_executed_units: 20000\n")

    def test_a_timeout_is_an_error(self):
        """Nothing in these programs takes time."""
        with self.assertRaises(RuntimeError):
            self.libfuzzer("stat::number_of_executed_units: 9\n", "timeout-12")


class Deciding(unittest.TestCase):
    """What the tables say."""

    def test_a_crash_after_the_budget_is_none(self):
        """afl-fuzz can go on for some executions."""
        self.assertEqual(roadblocks.solved_at(100, 100), 100)
        self.assertIsNone(roadblocks.solved_at(101, 100))
        self.assertIsNone(roadblocks.solved_at(None, 100))

    def test_half(self):
        """A campaign that did not get through needs more than any that did."""
        self.assertEqual(roadblocks.half([3, 1, 2]), 2)
        self.assertEqual(roadblocks.half([4, None, 2]), 4)
        self.assertIsNone(roadblocks.half([4, 2, None, None]))
        self.assertIsNone(roadblocks.half([None]))

    def test_against_the_expectation(self):
        """First how many, then how soon."""
        expected = {"solved": [2, 3], "half": [10, 20]}
        for firsts, said in (([10, 20, None], "as expected"), ([10, None, None], "fewer"),
                             ([1, 2, 3], "sooner"), ([30, 40, 50], "later"),
                             ([1, 2, 3, 4], "more")):
            self.assertEqual(roadblocks.compare(expected, firsts), said)
        self.assertEqual(roadblocks.compare({"solved": [0, 0]}, [None]), "as expected")


class ThePrograms(unittest.TestCase):
    """What the compilers made, without a campaign."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        cls.addClassCleanup(directory.cleanup)
        cls.work = Path(directory.name)
        change = mock.patch.object(roadblocks, "WORK", cls.work)
        change.start()
        cls.addClassCleanup(change.stop)
        cls.protocol = Protocol()
        roadblocks.compile_programs(cls.protocol)

    def harness(self, name, *arguments):
        """Runs a roadblock as libFuzzer has it."""
        settings = self.protocol.fuzzers["libfuzzer"]
        return subprocess.run(
            ["prlimit", "--core=1:1", self.work / "build" / name / "libfuzzer", *arguments],
            cwd=self.work, env=dict(os.environ, **settings["environment"]),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)

    def test_libfuzzer_sees_every_program(self):
        """The seeds reach edges. They would not in a function without instrumentation."""
        for name in self.protocol.programs:
            done = self.harness(name, "-runs=4", "-seed=101",
                                self.work / "build" / name / "seeds")
            self.assertEqual(done.returncode, 0, name)
            self.assertRegex(done.stdout.decode(), r"INITED cov: \d+", name)

    def test_a_jump_to_a_bad_address_is_kept(self):
        """The handler of the sanitizer must not crash before libFuzzer writes the input."""
        path = self.work / "jump"
        path.write_bytes(b"\x7f\x017c9e6679-SPLICE\x02\xfe\x00\xf4\x00\x00\x00")
        done = self.harness("long-block", path)
        self.assertIn(b"SUMMARY: ", done.stdout)
        self.assertNotEqual(done.returncode, -11)

    def test_every_fuzzer_has_the_checksum(self):
        """The compiler of AFL++ defines a macro that would turn it off."""
        path = self.work / "word"
        path.write_text("SEAL")
        for kind in ("plain", "aflpp", "aflpp-cmplog"):
            with open(path, "rb") as data:
                done = subprocess.run(["prlimit", "--core=1:1",
                                       self.work / "build/checksum-word" / kind],
                                      stdin=data, check=False)
            self.assertEqual(done.returncode, 0, kind)
        self.assertEqual(self.harness("checksum-word", path).returncode, 0)

    def test_an_input_leaves_nothing_for_the_next(self):
        """The marks of two inputs are not the bug, and the ones of one input are."""
        first, second = ("<record>" + "." * 24, "-" * 24 + "</record")
        paths = []
        for number, text in enumerate((first, second, first[:24] + second[24:])):
            paths.append(self.work / f"record-{number}")
            paths[-1].write_text(text)
        self.assertEqual(self.harness("two-halves", *paths[:2]).returncode, 0)
        self.assertNotEqual(self.harness("two-halves", paths[2]).returncode, 0)
        self.assertFalse(roadblocks.shows_the_bug("two-halves", paths[0]))
        self.assertTrue(roadblocks.shows_the_bug("two-halves", paths[2]))


class TheDocument(unittest.TestCase):
    """docs/roadblocks.md against the results that are published."""

    # The document has the names that a reader knows.
    NAMES = {"aflpp": "AFL++", "aflpp-cmplog": "AFL++ with CmpLog",
             "aflpp-transforms": "AFL++ with CmpLog at `-l 3AT`", "libfuzzer": "libFuzzer",
             "libfuzzer-value-profile": "libFuzzer with a value profile"}

    def setUp(self):
        self.protocol = Protocol()
        self.lines = DOCUMENT.read_text().splitlines()
        self.result = json.loads(RESULTS[-1].read_text())
        self.solved, self.counts, _ = roadblocks.tables(self.protocol, self.result).split("\n\n")

    def test_the_results_are_whole(self):
        """They are of this protocol, and no cell or seed is missing."""
        self.assertFalse(self.result["trial"])
        self.assertEqual(self.result["made_of"]["protocol"], self.protocol.digest)
        self.assertEqual(self.result["made_of"]["sources"], roadblocks.digest_of_sources())
        planned = roadblocks.planned(self.protocol, self.protocol.data["campaigns"]["seeds"], [],
                                     set())
        self.assertEqual(len(self.result["campaigns"]), len(planned))

    def test_how_many_got_through(self):
        """The last five columns of the first table, and one row more for the dictionary."""
        for row in self.solved.splitlines()[2:]:
            name, cells = row.split(" |", 1)
            if "dictionary" in name:
                counts = "".join(cells.split("**")).strip(" |").split(" | ")
                self.assertEqual(set(counts), {"10 of 10"})
                continue
            line = next(line for line in self.lines if line.startswith(f"{name}: "))
            self.assertTrue(line.endswith(f" |{cells}"), line)

    def test_the_executions(self):
        """A row of the second table for each configuration that got through once."""
        for row in self.counts.splitlines()[2:]:
            label, budget, middle, slowest, seeds = row.strip("| ").split(" | ")
            program, fuzzer = label.rsplit(", ", 1)
            shown = (f"| {program}, {self.NAMES[fuzzer.strip('`')]} | {budget} | {middle} "
                     f"| — | {slowest} | {seeds} |")
            self.assertEqual(shown in self.lines, seeds != "none", shown)


if __name__ == "__main__":
    unittest.main()
