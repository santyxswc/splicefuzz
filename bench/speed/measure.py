#!/usr/bin/env python3
# @file measure.py
# @brief Measures the executions per second of a fuzzer on the small targets and on a
#        library.
# @details Runs in the bench image: ./dev.sh bench bench/speed/measure.py --help
#          splicefuzz is built before, as bench/README.md says.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0

"""Measures the executions per second of a fuzzer on the small targets and on a library."""

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import machine  # noqa: E402

REPOSITORY = HERE.parents[1]
# The program as a release has it: static, with musl. It is built before, and
# the image does not have it.
SPLICEFUZZ = REPOSITORY / "target/x86_64-unknown-linux-musl/release/splicefuzz"
# A tmpfs in the container, so the disk takes no part in the figures.
WORK = Path("/tmp/speed")
AFL_DRIVER = "/opt/aflpp/lib/afl/libAFLDriver.a"
HARNESSES = {"return": b"seed\n", "parse": b"width=10\nheight=-20\n# note\n"}
FLAGS = ["-O2", "-g"]
# A library that bench/cves/bench.py built before, with AddressSanitizer.
LIBRARY = "libxml2"
LIBRARY_BUILDS = Path("/bench/build") / LIBRARY
# The two uses of what the target compares.
USED = ["--cmp", "--auto-dictionary"]


def run(command, log, accepted=(0,), **options):
    """Runs a command with its output in a file, and stops if it fails. A campaign
    that found something ends with another code than 0, and did not fail."""
    with open(log, "wb") as file:
        done = subprocess.run(command, stdout=file, stderr=subprocess.STDOUT, check=False, **options)
    if done.returncode not in accepted:
        sys.stderr.write(Path(log).read_text(errors="replace")[-3000:])
        sys.exit(f"measure: exit code {done.returncode}: {' '.join(map(str, command))}")


def afl_pass(target, seconds, cpu, directory, *arguments):
    """Runs afl-fuzz once. Returns the executions per second that it counted, and the
    executions."""
    environment = dict(
        os.environ,
        AFL_NO_UI="1",
        AFL_NO_AFFINITY="1",
        AFL_SKIP_CPUFREQ="1",
        AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1",
    )
    out = directory / "out"
    run(
        ["taskset", "-c", str(cpu), "afl-fuzz", "-V", str(seconds), "-s", "1", "-m", "none",
         "-i", directory / "seeds", "-o", out, "--", target, *arguments],
        directory / "log", env=environment, cwd=target.parent,
    )
    fields = {}
    for line in (out / "default/fuzzer_stats").read_text().splitlines():
        name, _, value = line.partition(":")
        fields[name.strip()] = value.strip()
    return float(fields["execs_per_sec"]), int(fields["execs_done"])


def afl_fork_pass(target, seconds, cpu, directory):
    """The same, where the driver of AFL++ ends its process after each input."""
    return afl_pass(target, seconds, cpu, directory, "-1")


def libfuzzer_pass(target, seconds, cpu, directory):
    """Runs a libFuzzer target once. Returns the same as afl_pass."""
    run(
        ["taskset", "-c", str(cpu), target, f"-max_total_time={seconds}", "-seed=1",
         "-print_final_stats=1", directory / "seeds"],
        directory / "log", cwd=directory,
    )
    text = (directory / "log").read_text(errors="replace")
    rate = machine.first_match(r"^stat::average_exec_per_sec:\s*(\d+)", text)
    done = machine.first_match(r"^stat::number_of_executed_units:\s*(\d+)", text)
    return float(rate), int(done)


def splicefuzz_pass(executor, *more):
    """Returns the function that runs a campaign with that executor once. What
    follows are more options of it."""
    def one_pass(target, seconds, cpu, directory):
        """Returns the same as afl_pass: all the executions over all the time."""
        out = directory / "out"
        run(
            ["taskset", "-c", str(cpu), SPLICEFUZZ, "fuzz", "-i", directory / "seeds", "-o", out,
             "--seed", "1", "--budget", f"{seconds}s", "--executor", executor, "--quiet",
             *more, "--", target],
            directory / "log", cwd=target.parent, accepted=(0, 1),
        )
        last = json.loads((out / "events.jsonl").read_text().splitlines()[-1])
        if last["event"] != "finished":
            sys.exit(f"measure: the log ends with {last['event']}")
        return last["executions"] * 1e6 / last["elapsed_us"], last["executions"]
    return one_pass


def splicefuzz_program(harness, *more):
    """Returns how the program with a main is compiled for splicefuzz."""
    return [SPLICEFUZZ, "cc", *more, "--", *FLAGS, HERE / "main.c", harness]


def splicefuzz_harness(harness, *more):
    """Returns how the harness alone is compiled for splicefuzz."""
    return [SPLICEFUZZ, "cc", "--driver", *more, "--", *FLAGS, harness]


# One entry for each way of running a target: how it is compiled, given the
# harness, and how one pass is run. A new fuzzer is a new entry, and nothing
# else changes. What starts a process for each input runs the program with a
# main, and what runs many inputs in one process has the harness.
ENGINES = {
    "aflpp-forkserver": (
        lambda harness: ["afl-cc", *FLAGS, HERE / "main.c", harness],
        afl_pass,
    ),
    "aflpp-persistent": (
        lambda harness: ["afl-cc", *FLAGS, harness, AFL_DRIVER],
        afl_pass,
    ),
    "libfuzzer": (
        lambda harness: ["clang", *FLAGS, "-fsanitize=fuzzer", harness],
        libfuzzer_pass,
    ),
    "splicefuzz-forkexec": (splicefuzz_program, splicefuzz_pass("forkexec")),
    "splicefuzz-forkserver": (splicefuzz_program, splicefuzz_pass("forkserver")),
    "splicefuzz-persistent": (splicefuzz_harness, splicefuzz_pass("persistent")),
    # Built with --cmp: first a campaign that does not ask what is compared, and
    # then one that does.
    "splicefuzz-forkserver-cmp-unused": (
        lambda harness: splicefuzz_program(harness, "--cmp"),
        splicefuzz_pass("forkserver"),
    ),
    "splicefuzz-persistent-cmp-unused": (
        lambda harness: splicefuzz_harness(harness, "--cmp"),
        splicefuzz_pass("persistent"),
    ),
    "splicefuzz-forkserver-cmp": (
        lambda harness: splicefuzz_program(harness, "--cmp"),
        splicefuzz_pass("forkserver", *USED),
    ),
    "splicefuzz-persistent-cmp": (
        lambda harness: splicefuzz_harness(harness, "--cmp"),
        splicefuzz_pass("persistent", *USED),
    ),
}
# The library has one program for the forkserver and for the persistent mode. AFL++
# needs an argument to have a process for each input.
LIBRARY_PASSES = {"aflpp-forkserver": afl_fork_pass}


def library_build(engine):
    """Returns what bench/cves/bench.py built of the library for an engine."""
    name = engine.partition("-")[0] + ("-cmp" if "-cmp" in engine else "")
    return LIBRARY_BUILDS / name / "out"


def build(engine, harness):
    """Compiles a target. Returns its directory. The library is there already."""
    compile_command, _ = ENGINES[engine]
    directory = WORK / f"{engine}-{harness}"
    directory.mkdir(parents=True)
    if harness == LIBRARY:
        return directory
    command = [*compile_command(HERE / f"{harness}.c"), "-o", directory / "target"]
    run(command, directory / "compile.log", env=dict(os.environ, AFL_QUIET="1"))
    return directory


def measure(engine, harness, number, directory, options):
    """Runs one pass on a target that was compiled, and returns its result."""
    _, one_pass = ENGINES[engine]
    place = directory / str(number)
    target = directory / "target"
    if harness == LIBRARY:
        one_pass = LIBRARY_PASSES.get(engine, one_pass)
        target = library_build(engine) / "target"
        shutil.copytree(library_build(engine) / "seeds", place / "seeds")
    else:
        (place / "seeds").mkdir(parents=True)
        (place / "seeds/seed").write_bytes(HARNESSES[harness])
    before = machine.load()
    rate, done = one_pass(target, options.seconds, options.cpu, place)
    print(f"{engine} {harness} pass {number + 1}: {rate:.0f}/s, load {before[0]}", flush=True)
    shutil.rmtree(place)
    return {"execs_per_sec": round(rate, 2), "execs": done, "load_before": before}


def measure_all(engines, options):
    """Compiles every target, and gives each one a pass in turn.

    The load of the machine changes over the minutes. In turns, it reaches all
    the rows of the table, and not the ones that happened to run then.
    """
    cases = [(engine, harness) for engine in engines for harness in options.targets]
    directories = {case: build(*case) for case in cases}
    passes = {case: [] for case in cases}
    for number in range(options.passes):
        for case in cases:
            passes[case].append(measure(*case, number, directories[case], options))
    return [
        {
            "engine": engine,
            "harness": harness,
            "median_execs_per_sec": statistics.median(
                entry["execs_per_sec"] for entry in passes[engine, harness]
            ),
            "passes": passes[engine, harness],
        }
        for engine, harness in cases
    ]


def main():
    """Reads the arguments, measures and writes the results."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engines", nargs="*", metavar="ENGINE",
                        help=f"all by default: {', '.join(ENGINES)}")
    parser.add_argument("--cpu", type=int, required=True, help="the CPU that every pass uses")
    parser.add_argument("--seconds", type=int, default=50)
    parser.add_argument("--passes", type=int, default=3)
    parser.add_argument("--targets", type=lambda text: text.split(","), default=list(HARNESSES),
                        help=f"{','.join(HARNESSES)} by default; {LIBRARY} is there too, "
                             "if bench/cves/bench.py built it")
    parser.add_argument("--output", type=Path, help="write the results here, as JSON")
    options = parser.parse_args()
    unknown = set(options.engines) - set(ENGINES)
    if unknown:
        parser.error(f"unknown engine {', '.join(sorted(unknown))}")
    engines = options.engines or list(ENGINES)
    unknown = set(options.targets) - {*HARNESSES, LIBRARY}
    if unknown:
        parser.error(f"unknown target {', '.join(sorted(unknown))}")
    for engine in engines if LIBRARY in options.targets else []:
        if not (library_build(engine) / "target").exists():
            parser.error(f"{LIBRARY} is not built for {engine}, see bench/README.md")
    if any(engine.startswith("splicefuzz") for engine in engines) and not SPLICEFUZZ.exists():
        parser.error(f"there is no {SPLICEFUZZ.relative_to(REPOSITORY)}, see bench/README.md")

    shutil.rmtree(WORK, ignore_errors=True)
    result = {
        "schema": "splicefuzz.bench.speed/1",
        "machine": machine.describe([options.cpu]),
        "seconds_per_pass": options.seconds,
        "flags": FLAGS,
        "results": measure_all(engines, options),
    }
    result["machine"]["load_average_after"] = machine.load()
    if options.output:
        options.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
