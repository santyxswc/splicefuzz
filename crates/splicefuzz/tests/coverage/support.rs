/*
 * @file support.rs
 * @brief The fuzzer's side of the protocol, in the few steps that a test needs.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The fuzzer's side of the protocol, in the few steps that a test needs.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::os::fd::AsRawFd as _;
use std::path::PathBuf;
use std::time::Duration;

use splicefuzz_e2e::program;
use splicefuzz_os::memfd::{CappedCapture, SealedInput};
use splicefuzz_os::shared::SharedRegion;
use splicefuzz_os::spawn::{CoreDumps, Exit, Launch, Limits, Running, Supervisor, Word};
use splicefuzz_proto::layout::{MAP_HEADER_LEN, MAP_VARIABLE, TABLE_VARIABLE, map_len, table_len};
use splicefuzz_proto::{AddressTable, MapHeader, ProtoError, decode_greeting};

/// @brief Deadline of a target that has to end by itself. It is far more than
/// it needs, also on a loaded machine.
pub const LONG: Duration = Duration::from_secs(120);

/// @brief A program and what it is started with.
pub struct Target {
    /// @brief Its path.
    program: PathBuf,
    /// @brief Its arguments.
    args: Vec<OsString>,
    /// @brief Its environment, without the variables of the protocol.
    env: Vec<(OsString, OsString)>,
}

/// @brief A target that is running.
pub struct Started {
    /// @brief The process.
    pub running: Running,
    /// @brief Its standard output.
    stdout: CappedCapture,
    /// @brief Its standard error.
    stderr: CappedCapture,
}

/// @brief What a target left behind, without its coverage.
#[derive(Debug, PartialEq, Eq)]
pub struct Ended {
    /// @brief How it ended.
    pub exit: Exit,
    /// @brief Its standard output.
    pub stdout: String,
    /// @brief Its standard error.
    pub stderr: String,
}

/// @brief What an execution with a map of the right size left behind.
pub struct Observed {
    /// @brief The process.
    pub ended: Ended,
    /// @brief The header of the region.
    pub header: MapHeader,
    /// @brief The counts, from position 0.
    pub counts: Vec<u8>,
}

impl Observed {
    /// @brief Gives the positions with a count.
    ///
    /// @return The positions.
    pub fn reached(&self) -> BTreeSet<usize> {
        (0..self.counts.len())
            .filter(|at| self.counts[*at] != 0)
            .collect()
    }
}

/// @brief Names a program of `testing/programs`.
///
/// The options of the sanitizers are those that the fuzzer sets. Programs
/// without them ignore the variables.
///
/// @param name The name of the program.
///
/// @return The program, without arguments.
pub fn target(name: &str) -> Target {
    let common = "abort_on_error=1:halt_on_error=1:symbolize=0";
    Target {
        program: program(name),
        args: Vec::new(),
        env: vec![
            (
                "ASAN_OPTIONS".into(),
                format!("{common}:detect_leaks=0").into(),
            ),
            ("UBSAN_OPTIONS".into(), common.into()),
        ],
    }
}

impl Target {
    /// @brief Adds an argument.
    ///
    /// @param arg The argument.
    ///
    /// @return The same target.
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// @brief Adds a variable.
    ///
    /// @param name The variable.
    ///
    /// @param value Its value.
    ///
    /// @return The same target.
    pub fn env(mut self, name: &str, value: &str) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }

    /// @brief Starts it.
    ///
    /// @param input Its standard input.
    ///
    /// @param map The coverage region, if it gets one.
    ///
    /// @param table The table of addresses, if it gets one.
    ///
    /// @return The target, already running.
    pub fn start(
        &self,
        input: &[u8],
        map: Option<&SharedRegion>,
        table: Option<&SharedRegion>,
    ) -> Started {
        let regions: Vec<_> = [(MAP_VARIABLE, map), (TABLE_VARIABLE, table)]
            .into_iter()
            .filter_map(|(variable, region)| Some((variable, region?)))
            .collect();
        self.start_with(input, &regions)
    }

    /// @brief Starts it with any regions.
    ///
    /// @param input Its standard input.
    ///
    /// @param regions The variable of each region, and the region.
    ///
    /// @return The target, already running.
    pub fn start_with(&self, input: &[u8], regions: &[(&str, &SharedRegion)]) -> Started {
        let stdout = CappedCapture::new(1 << 16).unwrap();
        let stderr = CappedCapture::new(1 << 16).unwrap();
        let given = self.env.iter();
        let mut env: Vec<(OsString, Word)> = given
            .map(|(name, value)| (name.clone(), value.into()))
            .collect();
        let mut inherit = Vec::new();
        for (variable, region) in regions {
            let descriptor = region.descriptor().unwrap();
            env.push((variable.into(), descriptor.as_raw_fd().to_string().into()));
            inherit.push(descriptor);
        }
        let launch = Launch {
            program: self.program.clone(),
            args: self.args.iter().map(Into::into).collect(),
            env,
            stdin: Some(SealedInput::new(input).unwrap().reader().unwrap()),
            stdout: Some(stdout.writer().unwrap()),
            stderr: stderr.writer().unwrap(),
            inherit,
            core_dumps: CoreDumps::Suppress,
            limits: Limits::default(),
        };
        Started {
            running: Supervisor::install().unwrap().spawn(launch).unwrap(),
            stdout,
            stderr,
        }
    }

    /// @brief Runs it without a fuzzer.
    ///
    /// @param input Its standard input.
    ///
    /// @return What it left behind.
    pub fn alone(&self, input: &[u8]) -> Ended {
        self.start(input, None, None).wait(LONG)
    }

    /// @brief Runs it without a fuzzer and gives its standard output, which does
    /// not have to be text.
    ///
    /// @param len How many bytes there have to be. A capture leaves out the
    /// zeros at its end, and here they come back.
    ///
    /// @return The bytes.
    pub fn output(&self, len: usize) -> Vec<u8> {
        let started = self.start(b"", None, None);
        assert_eq!(started.running.wait(LONG).unwrap(), Exit::Code(0));
        let mut bytes = started.stdout.contents().unwrap();
        assert!(bytes.len() <= len);
        bytes.resize(len, 0);
        bytes
    }

    /// @brief Sends a greeting.
    ///
    /// @return How the process ended, and what it said about its guards.
    pub fn greet(&self) -> (Ended, Result<u32, ProtoError>) {
        let map = SharedRegion::new(MAP_HEADER_LEN).unwrap();
        let ended = self.start(b"", Some(&map), None).wait(LONG);
        (ended, decode_greeting(&bytes(&map), 1 << 20))
    }

    /// @brief Gives the number of guards.
    ///
    /// @return The number.
    pub fn guards(&self) -> u32 {
        self.greet().1.unwrap()
    }

    /// @brief Sends a greeting that also asks for the table of addresses.
    ///
    /// @return The table.
    pub fn table(&self) -> AddressTable {
        let guards = self.guards();
        let map = SharedRegion::new(MAP_HEADER_LEN).unwrap();
        let table = SharedRegion::new(table_len(guards).unwrap()).unwrap();
        let ended = self.start(b"", Some(&map), Some(&table)).wait(LONG);
        assert_eq!((ended.exit, ended.stdout.as_str()), (Exit::Code(0), ""));
        assert_eq!(decode_greeting(&bytes(&map), guards), Ok(guards));
        AddressTable::decode(&bytes(&table), guards).unwrap()
    }

    /// @brief Creates a map with a position for every guard.
    ///
    /// @return The region, full of zeros.
    pub fn map(&self) -> SharedRegion {
        SharedRegion::new(map_len(self.guards()).unwrap()).unwrap()
    }

    /// @brief Runs it once with a map of the right size.
    ///
    /// @param input Its standard input.
    ///
    /// @return What it left behind.
    pub fn observe(&self, input: &[u8]) -> Observed {
        let mut map = self.map();
        let ended = self.start(input, Some(&map), None).wait(LONG);
        observe(ended, &mut map)
    }
}

impl Started {
    /// @brief Waits for the end, and reads what it wrote.
    ///
    /// @param timeout How long it may run.
    ///
    /// @return What it left behind.
    pub fn wait(self, timeout: Duration) -> Ended {
        let exit = self.running.wait(timeout).unwrap();
        let text =
            |capture: &CappedCapture| String::from_utf8(capture.contents().unwrap()).unwrap();
        Ended {
            exit,
            stdout: text(&self.stdout),
            stderr: text(&self.stderr),
        }
    }
}

/// @brief Takes the coverage out of a region after an execution.
///
/// @param ended How the target ended.
///
/// @param map The region.
///
/// @return What it left behind.
pub fn observe(ended: Ended, map: &mut SharedRegion) -> Observed {
    let mut counts = vec![0; map.len() - MAP_HEADER_LEN];
    let header = MapHeader::decode(&bytes(map)[..MAP_HEADER_LEN]).unwrap();
    map.take(MAP_HEADER_LEN, &mut counts).unwrap();
    Observed {
        ended,
        header,
        counts,
    }
}

/// @brief Copies a whole region.
///
/// @param region The region.
///
/// @return The copy.
pub fn bytes(region: &SharedRegion) -> Vec<u8> {
    let mut bytes = vec![0; region.len()];
    region.copy(0, &mut bytes).unwrap();
    bytes
}

/// @brief Runs a tool of LLVM that is next to the symbolizer.
///
/// It is started like a target, because this process adopts every child that it
/// does not know.
///
/// @param name The tool.
///
/// @param args Its arguments.
///
/// @return Its standard output.
pub fn tool(name: &str, args: &[OsString]) -> String {
    let target = Target {
        program: PathBuf::from(splicefuzz_e2e::SYMBOLIZER).with_file_name(name),
        args: args.to_vec(),
        env: Vec::new(),
    };
    let ended = target.alone(b"");
    assert_eq!(ended.exit, Exit::Code(0), "{}", ended.stderr);
    ended.stdout
}

/// @brief Finds the position of the function `visit` of `coverage.c`, which is
/// called as often as the input says.
///
/// @param target The program.
///
/// @return The position.
pub fn visit_position(target: &Target) -> usize {
    let table = target.table();
    let counts = target.observe(b"l\x07").counts;
    let found: Vec<usize> = (1..counts.len())
        .filter(|at| counts[*at] == 7)
        .filter(|at| {
            let location = table.locate(u32::try_from(*at).unwrap()).unwrap();
            location.is_function
        })
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found[0]
}
