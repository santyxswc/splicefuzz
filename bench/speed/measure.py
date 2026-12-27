#!/usr/bin/env python3
# @file measure.py
# @brief Measures the executions per second of a fuzzer on the small targets.
# @details Runs in the bench image: ./dev.sh bench bench/speed/measure.py --help
#          splicefuzz is built before, as bench/README.md says.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0

"""Measures the executions per second of a fuzzer on the small targets."""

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


def run(command, log, **options):
    """Runs a command with its output in a file, and stops if it fails."""
    with open(log, "wb") as file:
        done = subprocess.run(command, stdout=file, stderr=subprocess.STDOUT, check=False, **options)
    if done.returncode != 0:
        sys.stderr.write(Path(log).read_text(errors="replace")[-3000:])
        sys.exit(f"measure: exit code {done.returncode}: {' '.join(map(str, command))}")


def afl_pass(target, seconds, cpu, directory):
    """Runs afl-fuzz once. Returns the executions and the seconds it counted."""
    environment = dict(
        os.environ,
        AFL_NO_UI="1",
        AFL_NO_AFFINITY="1",
        AFL_SKIP_CPUFREQ="1",
        AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1",
    )
    out = directory / "out"
    run(
        ["taskset", "-c", str(cpu), "afl-fuzz", "-V", str(seconds), "-s", "1",
         "-i", directory / "seeds", "-o", out, "--", target],
        directory / "log", env=environment,
    )
    fields = {}
    for line in (out / "default/fuzzer_stats").read_text().splitlines():
        name, _, value = line.partition(":")
        fields[name.strip()] = value.strip()
    return float(fields["execs_per_sec"]), int(fields["execs_done"])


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


def splicefuzz_pass(executor):
    """Returns the function that runs a campaign with that executor once."""
    def one_pass(target, seconds, cpu, directory):
        """Returns the same as afl_pass: all the executions over all the time."""
        out = directory / "out"
        run(
            ["taskset", "-c", str(cpu), SPLICEFUZZ, "fuzz", "-i", directory / "seeds", "-o", out,
             "--seed", "1", "--budget", f"{seconds}s", "--executor", executor, "--quiet",
             "--", target],
            directory / "log",
        )
        last = json.loads((out / "events.jsonl").read_text().splitlines()[-1])
        if last["event"] != "finished":
            sys.exit(f"measure: the log ends with {last['event']}")
        return last["executions"] * 1e6 / last["elapsed_us"], last["executions"]
    return one_pass


def splicefuzz_program(harness):
    """Returns how the program with a main is compiled for splicefuzz."""
    return [SPLICEFUZZ, "cc", "--", *FLAGS, HERE / "main.c", harness]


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
    "splicefuzz-persistent": (
        lambda harness: [SPLICEFUZZ, "cc", "--driver", "--", *FLAGS, harness],
        splicefuzz_pass("persistent"),
    ),
}


def build(engine, harness):
    """Compiles a target. Returns its directory."""
    compile_command, _ = ENGINES[engine]
    directory = WORK / f"{engine}-{harness}"
    directory.mkdir(parents=True)
    command = [*compile_command(HERE / f"{harness}.c"), "-o", directory / "target"]
    run(command, directory / "compile.log", env=dict(os.environ, AFL_QUIET="1"))
    return directory


def measure(engine, harness, number, directory, options):
    """Runs one pass on a target that was compiled, and returns its result."""
    _, one_pass = ENGINES[engine]
    place = directory / str(number)
    (place / "seeds").mkdir(parents=True)
    (place / "seeds/seed").write_bytes(HARNESSES[harness])
    before = machine.load()
    rate, done = one_pass(directory / "target", options.seconds, options.cpu, place)
    print(f"{engine} {harness} pass {number + 1}: {rate:.0f}/s, load {before[0]}", flush=True)
    shutil.rmtree(place)
    return {"execs_per_sec": round(rate, 2), "execs": done, "load_before": before}


def measure_all(engines, options):
    """Compiles every target, and gives each one a pass in turn.

    The load of the machine changes over the minutes. In turns, it reaches all
    the rows of the table, and not the ones that happened to run then.
    """
    cases = [(engine, harness) for engine in engines for harness in HARNESSES]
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
    parser.add_argument("--output", type=Path, help="write the results here, as JSON")
    options = parser.parse_args()
    unknown = set(options.engines) - set(ENGINES)
    if unknown:
        parser.error(f"unknown engine {', '.join(sorted(unknown))}")
    engines = options.engines or list(ENGINES)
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
