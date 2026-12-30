#!/usr/bin/env python3
# @file campaign.py
# @brief Runs the fuzzers of a level, one on each core, and keeps what they saved.
# @details Runs in the bench image, through eval.py. A run leaves a directory in the
#          volume with `result.json` and one archive for each state that had something
#          new. `running.json` is there while it runs, and says that it was cut if it is
#          still there afterwards.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Runs the fuzzers of a level, one on each core, and keeps what they saved."""

import datetime
import fcntl
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import bench as cves
import machine
import targets
from keeper import born, Corpus, Full, Keeper, check_room, crash_files, keep_crashes
from meter import Meter
from protocol import waves

SCHEMA = "splicefuzz.bench.eval.run/1"
# Where the fuzzers write: a file system in memory, or the disk of the volume.
LIVE = {"memory": Path("/tmp/eval-live"), "disk": targets.VOLUME / "live"}
# How often a libFuzzer that was started is looked at until it runs new inputs, in seconds.
TICK = 0.02
# A fuzzer that ends sooner than this did not work at all.
AT_ONCE = 10
# After so many of those one after another the harness ends: it is the bench that is broken.
BROKEN = 3
# What libFuzzer says when it starts its first job, in its fork mode.
BEGAN = re.compile(r"^INFO: -fork=\d+: \d+ seed inputs, starting", re.M)
# What it says at the end of each job: how many inputs all of them ran, and its number.
JOB = re.compile(r"^#(\d+): cov: .* job: (\d+)", re.M)


# The most that the log of a fuzzer may have, and how much of its start is kept. Without a
# terminal afl-fuzz writes a line for each input that it takes from its queue, which on a
# fast target is megabytes in a minute.
LOG_LIMIT = 4 << 20
LOG_START = 64 << 10


def now():
    """Returns the time, in UTC."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json(path, value):
    """Writes a file that is there whole or not at all."""
    partial = path.with_name(f".{path.name}.partial")
    partial.write_text(json.dumps(value) + "\n")
    partial.rename(path)


def executions(build, out, log):
    """Returns how many inputs a fuzzer says that it ran, or None."""
    if build.startswith("splicefuzz"):
        found = None
        events = out / "campaign/events.jsonl"
        if events.exists():
            with open(events, encoding="ascii") as lines:
                for line in lines:
                    # The last one can be cut, if the fuzzer was killed.
                    if line.endswith("\n") and '"executions"' in line:
                        event = json.loads(line)
                        if event["event"] in ("progress", "finished"):
                            found = event["executions"]
        return found
    if build == "aflpp":
        stats = out / "campaign/default/fuzzer_stats"
        match = stats.exists() and re.search(r"^execs_done\s*:\s*(\d+)", stats.read_text(), re.M)
        return int(match.group(1)) if match else None
    # libFuzzer adds the inputs of a job when it ends. The one that runs has a log of its
    # own, with a line for each input that it keeps, and at least at each power of two.
    jobs = JOB.findall(log.read_text(errors="replace"))
    found, last = map(int, jobs[-1]) if jobs else (None, 0)
    for path in out.glob("tmp/*/*.log"):
        if path.stem.isdigit() and int(path.stem) > last:
            try:
                counts = re.findall(r"^#(\d+)\t", path.read_text(errors="replace"), re.M)
            except FileNotFoundError:
                continue
            if counts:
                found = (found or 0) + int(counts[-1])
    return found


def used(directory):
    """Returns the bytes that a directory takes, by its blocks."""
    return sum((Path(place) / name).lstat().st_blocks * 512
               for place, _, names in os.walk(directory) for name in names)


class Log:
    """What a fuzzer writes to its output, cut in the middle if it is long."""

    def __init__(self, path):
        self.path = path
        self.start = None

    def cut(self):
        """Empties a log that is too long. The fuzzer writes at the end of the file, wherever
        that is, so it does not notice."""
        if self.path.stat().st_size > LOG_LIMIT:
            if self.start is None:
                with open(self.path, "rb") as file:
                    self.start = file.read(LOG_START)
            os.truncate(self.path, 0)

    def keep(self, path):
        """Writes what is left of it to a file."""
        end = self.path.read_bytes()
        if self.start is not None:
            end = self.start + b"\n[...]\n" + end[-LOG_START:]
        path.write_bytes(end)


class Fuzzer:
    """A fuzzer that is running on its core, started again if the protocol says so."""

    def __init__(self, protocol, run, core, out, program, meter):
        self.settings = protocol["fuzzer"][run.fuzzer]
        self.run = run
        self.core = core
        self.out = out
        self.program = program
        self.meter = meter
        self.level = protocol["level"][run.level]
        self.more = []
        if self.level["kind"] == "bugs":
            self.more = protocol["bugs"]["more"].get(run.fuzzer, [])
        self.second = None
        if "second" in self.settings:
            self.second = program.parents[2] / self.settings["second"] / "out/target"
        self.seeds = program.parent / "seeds"
        if self.level.get("seeds") == "uninformed":
            self.seeds = targets.UNINFORMED
        self.restarts = 0
        # How long each start of one that is started again took until it made inputs.
        self.starts = []
        self.started = 0.0
        self.beginning = False
        self.executions = 0
        self.process = None
        self.log = Log(out / "log")

    def command(self):
        """Returns the command line, as the protocol has it."""
        dictionary = self.program.parent / "dictionary"
        values = {"splicefuzz": targets.SPLICEFUZZ, "seeds": self.seeds, "out": self.out,
                  "dictionary": dictionary, "target": self.program, "second": self.second,
                  # One that is started again would do the same again with the same number.
                  "seed": self.run.seed + 100_000 * self.restarts}
        parts = [*self.settings["command"], *self.more]
        if dictionary.exists():
            parts += self.settings["dictionary"]
        parts += self.settings["target"]
        return ["taskset", "-c", str(self.core), "prlimit", "--core=1:1",
                *(part.format(**values) for part in parts)]

    def start(self):
        """Starts the fuzzer, or starts it again."""
        # The others want to make their directory themselves.
        for name in self.settings.get("directories", []):
            (self.out / name).mkdir(parents=True, exist_ok=True)
        added = {name: value.format(out=self.out)
                 for name, value in self.settings.get("environment", {}).items()}
        self.log.path.unlink(missing_ok=True)
        self.started = time.monotonic()
        self.beginning = bool(self.settings.get("restart"))
        with open(self.log.path, "ab") as log:
            # The parent of the program is where its build put what it reads.
            self.process = subprocess.Popen(  # pylint: disable=consider-using-with
                self.command(), cwd=self.program.parent, stdin=subprocess.DEVNULL, stdout=log,
                stderr=subprocess.STDOUT, start_new_session=True,
                env=dict(os.environ, **added))

    def ended(self):
        """Tells whether the fuzzer is not running any more. One that should go on by itself
        and ended all the same is started again, if it had worked at all."""
        if self._running():
            return False
        self._look_at_start(True)
        self.executions += executions(self.settings["build"], self.out, self.out / "log") or 0
        if self.settings.get("restart") and time.monotonic() - self.started >= AT_ONCE:
            self.restarts += 1
            self.start()
            return False
        return True

    def wait(self, seconds):
        """Waits for some seconds, or less if the fuzzer ends before: one that is started
        again would lose the time until somebody looks."""
        if self.beginning:
            self._look_at_start(False)
            seconds = min(seconds, TICK)
        number = os.pidfd_open(self.process.pid)
        try:
            select.select([number], [], [], seconds)
        finally:
            os.close(number)

    def _look_at_start(self, over):
        """Takes the time of a start, when the fuzzer makes inputs or has ended before."""
        if self.beginning and (over or BEGAN.search(self.log.path.read_text(errors="replace"))):
            self.starts.append(time.monotonic() - self.started)
            self.beginning = False

    def saved_limit(self):
        """Tells whether splicefuzz saved as many inputs as it may for one way of ending. Then
        it found others that are in no file."""
        command = [*self.settings["command"], *self.more]
        if not self.settings["build"].startswith("splicefuzz"):
            return None
        limit = 8
        if "--max-findings" in command:
            limit = int(command[command.index("--max-findings") + 1])
        ways = {}
        for name in ("crashes", "hangs", "not-reproduced"):
            for path in crash_files([self.out / "campaign" / name]):
                way = (name, path.name.partition(",")[2])
                ways[way] = ways.get(way, 0) + 1
        return max(ways.values(), default=0) >= limit

    def record(self):
        """Returns what a record says about the fuzzer."""
        again = self.starts[1:]
        return {"exit": self.process.returncode, "restarts": self.restarts,
                "restarting": round(sum(again), 2),
                "longest_restart": round(max(again, default=0), 2),
                "executions": self.executions, "saved_limit": self.saved_limit()}

    def _running(self):
        """Looks at the process, and takes what it used when it has ended."""
        if self.process.returncode is not None:
            return False
        number, status, usage = os.wait4(self.process.pid, os.WNOHANG)
        if number == 0:
            return True
        self.process.returncode = os.waitstatus_to_exitcode(status)
        self.meter.ended += usage.ru_utime + usage.ru_stime
        return False

    def _interrupt(self):
        """Sends SIGINT to the fuzzer, or to everything that it started as a terminal does."""
        if self.settings.get("interrupt") == "group":
            os.killpg(self.process.pid, signal.SIGINT)
        else:
            self.process.send_signal(signal.SIGINT)

    def stop(self, grace):
        """Asks the fuzzer to end, and ends everything that it started if it does not."""
        clean = True
        if self._running():
            # libFuzzer removes the log of its last job when it ends.
            before = executions(self.settings["build"], self.out, self.out / "log") or 0
            self._interrupt()
            limit = time.monotonic() + grace
            following = time.monotonic() + 1
            while self._running():
                if time.monotonic() > limit:
                    clean = False
                    break
                if self.settings.get("interrupt") == "group" and time.monotonic() > following:
                    # Between two jobs, the first one can have been too early.
                    self._interrupt()
                    following += 1
                time.sleep(0.05)
            self.executions += max(before, executions(
                self.settings["build"], self.out, self.out / "log") or 0)
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        while self._running():
            time.sleep(0.05)
        return clean


class Bugs:
    """The crashes of a run, looked at while it runs, in a thread of its own: to run them
    again takes time, and the clock of the run does not wait."""

    def __init__(self, name, begin, crashes, every):
        self.name = name
        self.target = cves.descriptions()[name]
        self.begin = begin
        self.directory = crashes
        self.seen = {}
        self.found = {}
        self.others = {}
        self.files = 0
        self.every = every
        self.end = threading.Event()
        self.failure = None
        self.thread = threading.Thread(target=self._work)

    def _work(self):
        """Looks from time to time until it is told to end."""
        try:
            while not self.end.wait(self.every):
                self.look()
        except BaseException as error:  # pylint: disable=broad-except
            self.failure = error

    def finish(self, whole):
        """Ends the thread. Then it looks at what is left, if the run is a whole one."""
        self.end.set()
        self.thread.join()
        if self.failure:
            raise self.failure
        if whole:
            self.look()

    def look(self):
        """Runs the new inputs again, in the order in which they were saved."""
        fresh = []
        for path in crash_files([self.directory]):
            if path.name not in self.seen:
                self.seen[path.name] = True
                fresh.append((born(path) - self.begin, path))
        for seconds, path in sorted(fresh):
            if self.complete():
                # The others are not looked at.
                break
            self.files += 1
            crash = cves.replay(self.name, path, targets.BUG_BUILDS)
            cve = cves.identify(self.target, crash)
            if cve:
                self.found.setdefault(cve, round(seconds, 2))
            else:
                name = f"{crash['error']} in {(crash['frames'] or ['?'])[0]}"
                self.others.setdefault(name, round(seconds, 2))

    def left(self):
        """Returns how many files were not run again, because every CVE was seen."""
        return len(crash_files([self.directory])) - self.files

    def complete(self):
        """Tells whether every CVE of the target was seen."""
        if self.failure:
            raise self.failure
        return all(bug["cve"] in self.found for bug in self.target["bug"])


class Harness:
    """Runs a level. `digest` is the one of the scripts, from when the command began."""

    def __init__(self, protocol, level, cores, digest):
        self.digest = digest
        self.protocol = protocol
        self.level = level
        self.plan = protocol["level"][level]
        self.cores = cores
        self.place = targets.VOLUME / protocol["name"] / level
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.broken = 0
        self.failure = None
        # Why the runs of this moment were cut.
        self.why = "the harness was stopped"
        self.live = LIVE[self.plan.get("on", "memory")]

    def pending(self, repetitions=None):
        """Returns the runs that have no result, the groups that were cut first, as groups."""
        left = [run for run in self.protocol.runs(self.level)
                if not (self.place / run.name / "result.json").exists()
                and (repetitions is None or run.repetition in repetitions)]
        cut = {(run.target, run.repetition) for run in left
               if (self.place / run.name / "cuts.json").exists()}
        return sorted(left, key=lambda run: (run.target, run.repetition) not in cut)

    def note_cuts(self):
        """Writes down which runs were cut by the end of an earlier harness."""
        for path in self.place.glob("*/running.json"):
            cuts = path.with_name("cuts.json")
            before = json.loads(cuts.read_text()) if cuts.exists() else []
            write_json(cuts, [*before, {"why": "the harness was killed",
                                        **json.loads(path.read_text())}])
            path.unlink()

    def check(self):
        """Ends if the machine or the builds are not what the protocol says."""
        wanted = self.protocol["machine"]
        problems = []
        if not set(self.cores) <= set(wanted["cores"]):
            problems.append(f"the protocol allows the cores {wanted['cores']}")
        if len(set(self.cores)) != len(self.cores):
            problems.append("a core is named twice")
        for core in self.cores:
            siblings = Path(f"/sys/devices/system/cpu/cpu{core}/topology/thread_siblings_list")
            pair = f"{core},{core + wanted['sibling']}"
            if siblings.read_text().strip() != pair:
                problems.append(f"the threads of core {core} are not {pair}")
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        needed = len(self.cores) + len(wanted["harness"])
        if quota != "max" and int(quota) / int(period) < needed:
            # With less, the kernel would stop the fuzzers when the harness works.
            problems.append(f"the container needs SPLICEFUZZ_CPUS={needed} for these cores")
        self.live.mkdir(parents=True, exist_ok=True)
        room = shutil.disk_usage(self.live).free >> 20
        if room < wanted["memory_directory"] * len(self.cores):
            problems.append(f"there are {room} MiB for what the fuzzers write; if that is in "
                            "/tmp, set SPLICEFUZZ_TMP and SPLICEFUZZ_MEMORY")
        targets.check_tools(self.protocol)
        for name in self.plan["targets"]:
            if self.plan["kind"] == "coverage":
                for compiler in targets.compilers_of(self.protocol, name):
                    if not targets.is_built(self.protocol, name, compiler):
                        problems.append(f"{name} is not built as {compiler}")
            else:
                library = self.protocol["cves"][name]
                for engine in targets.bug_engines(self.protocol):
                    stamp = targets.BUG_BUILDS / library / engine / "stamp"
                    wanted_stamp = targets.bug_recipe(self.protocol, library, engine)
                    if not stamp.exists() or stamp.read_text() != wanted_stamp:
                        problems.append(f"{name} is not built as {engine}")
        for path in self.place.glob("*/result.json"):
            if json.loads(path.read_text())["protocol"] != self.protocol.digest:
                problems.append(f"{path.parent.name} is of another protocol")
        if problems:
            sys.exit("eval: " + "\neval: ".join(problems))

    def run(self, repetitions=None):
        """Runs what has no result yet, in waves of one run on each core."""
        self.place.mkdir(parents=True, exist_ok=True)
        with open(self.place / "lock", "w", encoding="ascii") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                sys.exit("eval: this level is running already")
            self.check()
            self.note_cuts()
            os.sched_setaffinity(0, set(self.protocol["machine"]["harness"]))
            left = self.pending(repetitions)
            print(f"{self.level}: {len(left)} runs to do", flush=True)
            for number in (signal.SIGTERM, signal.SIGINT):
                signal.signal(number, lambda *_: self.stop.set())
            for wave in waves(left, len(self.cores), self.protocol.pair):
                if self.stop.is_set():
                    break
                self._wave(wave)
        if self.failure:
            raise self.failure
        if self.stop.is_set():
            sys.exit("eval: it was stopped; the same command goes on, and does the runs that "
                     "were cut again")

    def _wave(self, wave):
        """Does the runs of a wave at the same time, and waits for the last one."""
        begin = now()
        size = {}
        for run in wave:
            size[run.target, run.repetition] = size.get((run.target, run.repetition), 0) + 1
        threads = []
        for core, run in zip(self.cores, wave):
            split = size[run.target, run.repetition] < len(self.plan["fuzzers"])
            if split:
                self._mark_split(run)
            threads.append(threading.Thread(target=self._one, args=(run, core, begin, split)))
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    def _mark_split(self, run):
        """Writes into the records of a group that not all of it ran at the same time. They
        said that it did if the harness was stopped when only a part of it had ended."""
        for fuzzer in self.plan["fuzzers"]:
            path = self.place / f"{run.target}.{fuzzer}.{run.repetition:02}/result.json"
            if path.exists():
                record = json.loads(path.read_text())
                if not record["split"]:
                    write_json(path, {**record, "split": True})

    def _one(self, run, core, wave, split):
        """Does one run and writes its record. A failure of it ends all of them."""
        directory = self.place / run.name
        directory.mkdir(exist_ok=True)
        for old in (*directory.glob("state-*"), *directory.glob("crashes*")):
            old.unlink()
        running = {"begin": now(), "wave": wave, "core": core, "seconds": 0}
        write_json(directory / "running.json", running)
        out, links = self.live / f"core-{core}", self.live / f"links-{core}"
        try:
            for place in (out, links):
                shutil.rmtree(place, ignore_errors=True)
                place.mkdir(parents=True)
            builds = targets.recipes(self.protocol, run.level, run.target, run.fuzzer)
            record = self._watch(run, core, out, directory, running)
        except BaseException as error:  # pylint: disable=broad-except
            with self.lock:
                if not self.failure:
                    self.failure = error
                    self.why = str(error) if isinstance(error, Full) else \
                        f"the harness failed: {type(error).__name__}"
            self.stop.set()
            record = None
        try:
            if record is None:
                # It was cut. running.json stays, and the next harness finds it.
                write_json(directory / "running.json", {**running, "why": self.why})
                return
            cuts = directory / "cuts.json"
            write_json(directory / "result.json", {
                "schema": SCHEMA, "protocol": self.protocol.digest,
                "harness": self.digest, "builds": builds,
                "level": run.level, "target": run.target, "fuzzer": run.fuzzer,
                "repetition": run.repetition,
                # libFuzzer takes no number.
                "seed": run.seed if "{seed}" in self.protocol["fuzzer"][run.fuzzer]["command"]
                else None, "begin": running["begin"],
                "wave": wave, "split": split, "core": core,
                "cuts": json.loads(cuts.read_text()) if cuts.exists() else [], **record})
            (directory / "running.json").unlink()
        finally:
            for place in (out, links):
                shutil.rmtree(place, ignore_errors=True)
        print(f"{run.level}: {run.name} on core {core} {record['ended']} after "
              f"{record['seconds']:.0f} s, {record['executions']} executions", flush=True)
        self._count_broken(record)

    def _count_broken(self, record):
        """Ends the harness if nothing works: then it is the bench, and not a result."""
        with self.lock:
            at_once = record["ended"] == "died" and record["seconds"] < AT_ONCE
            self.broken = self.broken + 1 if at_once else 0
            if self.broken >= BROKEN and not self.failure:
                self.failure = RuntimeError(f"{BROKEN} fuzzers ended at once, one after another")
                self.stop.set()

    def _watch(self, run, core, out, directory, running):
        """Runs the fuzzer to its end. Returns what there is to say about it, or None if
        the harness was asked to stop."""
        coverage = self.plan["kind"] == "coverage"
        build = self.protocol["fuzzer"][run.fuzzer]["build"]
        if coverage:
            program = targets.BUILDS / run.target / build / "out/target"
        else:
            program = targets.BUG_BUILDS / self.protocol["cves"][run.target] / build / "out/target"
        wanted, every = self.protocol["machine"], self.protocol["states"]["every"]
        check_room(self.live, wanted["spare"])
        meter = Meter(core, core + wanted["sibling"])
        fuzzer = Fuzzer(self.protocol, run, core, out, program, meter)
        corpus = None
        if coverage:
            corpus = Corpus(
                out / fuzzer.settings["corpus"], self.live / f"links-{core}",
                [targets.sha256(path.read_bytes()) for path in fuzzer.seeds.iterdir()],
                (out, fuzzer.settings["unfinished"]) if "unfinished" in fuzzer.settings else None)
        where = machine.moment(core)
        looks = []
        begin, clock = time.monotonic(), time.time()
        keeper = Keeper(self.protocol, corpus, directory, self.live, begin)
        crashes = [out / name for name in fuzzer.settings["crashes"]]
        bugs = None
        if not coverage:
            bugs = Bugs(self.protocol["cves"][run.target], clock, crashes[0],
                        self.protocol["bugs"]["look"])
        ended = None
        limit = self.plan["seconds"]
        following = every
        fuzzer.start()
        keeper.start()
        if bugs:
            bugs.thread.start()
        try:
            while ended is None:
                spent = time.monotonic() - begin
                running["seconds"] = round(spent)
                keeper.check()
                if self.stop.is_set():
                    return None
                if not fuzzer.settings.get("restart"):
                    # What the others write is short, and is read to know why they ended.
                    fuzzer.log.cut()
                if fuzzer.ended():
                    ended = "died"
                elif spent >= limit:
                    ended = "at the limit"
                elif bugs and bugs.complete():
                    ended = "every bug found"
                if ended or spent >= following:
                    looks.append(meter.look(fuzzer.process.pid))
                    following += every
                    write_json(directory / "running.json", running)
                else:
                    wake = min(following, limit) - (time.monotonic() - begin)
                    fuzzer.wait(max(0.0, min(1.0, wake)))
        finally:
            keeper.last_look()
            clean = fuzzer.stop(self.protocol["states"]["grace"])
            clocks = {"wall": [round(clock, 3), round(time.time(), 3)],
                      "monotonic": [round(begin, 3), round(time.monotonic(), 3)]}
            keeper.finish()
            if bugs:
                bugs.finish(ended is not None)
        keeper.check()
        fuzzer.log.keep(directory / "log")
        record = {"machine": where, "clocks": clocks, "seconds": round(spent, 1), "ended": ended,
                  "clean": clean, **fuzzer.record(), "used": used(out), "looks": looks}
        if coverage:
            kept = keep_crashes(crash_files(crashes), directory / "crashes.tar.xz",
                                self.protocol["states"]["crash_bytes"])
            return {**record, **keeper.record(), "crashes": kept}
        found = {cve: seconds for cve, seconds in bugs.found.items() if seconds <= limit}
        return {**record, "found": found, "other_errors": bugs.others, "crash_files": bugs.files,
                "crashes_left": bugs.left()}
