#!/usr/bin/env python3
# @file measure.py
# @brief Measures the executions per second of a fuzzer on the small targets.
# @details Runs in the bench image: ./dev.sh bench bench/speed/measure.py --help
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


# One entry for each way of running a target: how it is compiled, given the
# harness, and how one pass is run. A new fuzzer is a new entry, and nothing
# else changes. The executors of splicefuzz come here: the forkserver on the
# program with a main, and the persistent mode on the harness.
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
}


def measure(engine, harness, options):
    """Compiles a target, runs the passes and returns the result."""
    compile_command, one_pass = ENGINES[engine]
    directory = WORK / f"{engine}-{harness}"
    directory.mkdir(parents=True)
    target = directory / "target"
    command = [*compile_command(HERE / f"{harness}.c"), "-o", target]
    run(command, directory / "compile.log", env=dict(os.environ, AFL_QUIET="1"))
    passes = []
    for number in range(options.passes):
        place = directory / str(number)
        (place / "seeds").mkdir(parents=True)
        (place / "seeds/seed").write_bytes(HARNESSES[harness])
        before = machine.load()
        rate, done = one_pass(target, options.seconds, options.cpu, place)
        passes.append({"execs_per_sec": rate, "execs": done, "load_before": before})
        print(f"{engine} {harness} pass {number + 1}: {rate:.0f}/s, load {before[0]}", flush=True)
        shutil.rmtree(place)
    return {
        "engine": engine,
        "harness": harness,
        "median_execs_per_sec": statistics.median(entry["execs_per_sec"] for entry in passes),
        "passes": passes,
    }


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

    shutil.rmtree(WORK, ignore_errors=True)
    result = {
        "schema": "splicefuzz.bench.speed/1",
        "machine": machine.describe([options.cpu]),
        "seconds_per_pass": options.seconds,
        "flags": FLAGS,
        "results": [
            measure(engine, harness, options)
            for engine in options.engines or ENGINES
            for harness in HARNESSES
        ],
    }
    result["machine"]["load_average_after"] = machine.load()
    if options.output:
        options.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
