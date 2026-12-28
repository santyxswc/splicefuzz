/*
 * @file sandbox.rs
 * @brief Where a target runs, as the options say it and as it is.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Where a target runs, as the options say it and as it is.
//!
//! A target gets namespaces of its own from a launcher, which is a program that calls
//! [`enter`] first in its `main`. The command line is one. A program that uses this
//! library can be one too, or name the command line in [`SandboxOptions::launcher`].

use std::fmt::Write as _;
use std::io;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use serde::Serialize;
use splicefuzz_exec::{Arg, Layer, Layers, Sandbox};
use splicefuzz_os::probe;
use splicefuzz_os::sandbox::{self, Trial};

pub use splicefuzz_os::sandbox::enter;

use crate::Error;
use crate::limits::size;
use crate::repro::Symbolizer;
use crate::target::escaped_path;
use crate::triaging::command::quoted;

/// @brief Most bytes in the temporary directories of a target, by default: 64 MiB.
pub const TEMPORARY_SIZE: u64 = 64 << 20;

/// @brief Most processes and threads of a target at the same time, by default.
pub const PROCESSES: u64 = 256;

/// @brief After how many inputs a campaign starts its target again, by default.
pub const RESTART: NonZeroU32 = NonZeroU32::new(50_000).unwrap();

/// @brief The path that leads a program to itself.
pub const THIS_PROGRAM: &str = "/proc/self/exe";

/// @brief What is hidden besides the home of the user, if it is there.
const HIDDEN: [&str; 4] = ["/root", "/run", "/mnt", "/media"];

/// @brief Whether a target runs in a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxMode {
    /// @brief With the layers that this machine allows. The report says which ones.
    #[default]
    Auto,
    /// @brief With all of them, or not at all.
    Require,
    /// @brief Without any. The target can do what this process can.
    Off,
}

impl SandboxMode {
    /// @brief Gives the name of the mode on the command line.
    ///
    /// @return The name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Require => "require",
            Self::Off => "off",
        }
    }
}

/// @brief Where a target runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOptions {
    /// @brief Whether there is a sandbox. [`SandboxMode::Auto`] by default.
    pub mode: SandboxMode,
    /// @brief The program that calls [`enter`], which is [`THIS_PROGRAM`] if this one
    /// does. By default `None`, and then there is no sandbox.
    ///
    /// @warning A program that does not call [`enter`] would be started with arguments
    /// that it does not know.
    pub launcher: Option<PathBuf>,
    /// @brief What else is hidden from the target. By default nothing. The home of the
    /// user, `/root`, `/run`, `/mnt`, `/media` and the output directory always are.
    pub hide: Vec<PathBuf>,
    /// @brief What the target sees, read-only, although it is hidden. By default
    /// nothing. The program itself is always there.
    pub show: Vec<PathBuf>,
    /// @brief Most bytes in `/tmp`, `/var/tmp` and `/dev/shm` together, which are new
    /// and empty for the target. [`TEMPORARY_SIZE`] by default.
    pub temporary_size: u64,
    /// @brief Most processes and threads of the target at the same time.
    /// [`PROCESSES`] by default, and `None` for no limit.
    pub processes: Option<u64>,
}

impl Default for SandboxOptions {
    /// @brief Gives [`SandboxMode::Auto`] without a launcher.
    ///
    /// @return The options.
    fn default() -> Self {
        Self {
            mode: SandboxMode::default(),
            launcher: None,
            hide: Vec::new(),
            show: Vec::new(),
            temporary_size: TEMPORARY_SIZE,
            processes: Some(PROCESSES),
        }
    }
}

impl SandboxOptions {
    /// @brief Writes the options of the command line that ask for this.
    ///
    /// @return Each one after a space, quoted for a shell. The ones that have their
    /// default are left out.
    #[must_use]
    pub fn arguments(&self) -> String {
        let default = Self::default();
        let mut text = String::new();
        // Writing to a `String` does not fail.
        if self.mode != default.mode {
            let _ = write!(text, " --sandbox {}", self.mode.name());
        }
        for (name, paths) in [("hide", &self.hide), ("show", &self.show)] {
            for path in paths {
                let _ = write!(text, " --sandbox-{name} {}", quoted(path.as_os_str()));
            }
        }
        if self.temporary_size != default.temporary_size {
            let _ = write!(text, " --sandbox-tmp-size {}", size(self.temporary_size));
        }
        if self.processes != default.processes {
            let _ = write!(text, " --process-limit {}", or_none(self.processes));
        }
        text
    }

    /// @brief Finds out what this machine allows and prepares the sandbox.
    ///
    /// @return The sandbox, if there is any, and what there is to say about it.
    ///
    /// @retval `Err(Error::NoSandbox(_))` All layers are required and one is missing.
    ///
    /// @retval `Err(Error::SandboxPath { .. })` A path cannot be hidden or shown.
    pub(crate) fn resolve(&self) -> Result<Confined, Error> {
        let found = match (self.mode, &self.launcher) {
            (SandboxMode::Off, _) => Err("it was turned off".to_owned()),
            (_, None) => Err("this program named no launcher".to_owned()),
            (_, Some(launcher)) => {
                sandbox::probe(launcher).map_err(|error| format!("the launcher failed: {error}"))
            }
        };
        let states = Layer::ALL.map(|layer| (layer, self.state(layer, &found)));
        let report = SandboxReport {
            options: self.clone(),
            layers: states.to_vec(),
            hidden: Vec::new(),
            working_directory_hidden: false,
            symbolizer_hidden: None,
        };
        let missing = states_of(&report.layers, |state| {
            matches!(state, LayerState::Missing(_))
        });
        if self.mode == SandboxMode::Require && missing > 0 {
            return Err(Error::NoSandbox(report.summary()));
        }
        let layers = report
            .layers
            .iter()
            .filter(|(_, state)| *state == LayerState::InPlace)
            .fold(Layers::default(), |layers, (layer, _)| layers.with(*layer));
        let mut confined = Confined {
            sandbox: None,
            report,
        };
        if let Some(launcher) = self.launcher.clone().filter(|_| !layers.is_empty()) {
            let sandbox = Sandbox::new(launcher, layers, self.temporary_size, self.processes);
            confined.sandbox = Some(sandbox);
            confined.fill()?;
        }
        Ok(confined)
    }

    /// @brief Decides what is said about a layer.
    ///
    /// @param layer The layer.
    ///
    /// @param found The result of the trial, or why there was none.
    ///
    /// @return What it is.
    fn state(&self, layer: Layer, found: &Result<Trial, String>) -> LayerState {
        let trial = match found {
            _ if self.mode == SandboxMode::Off => return LayerState::Off,
            _ if layer == Layer::Processes && self.processes.is_none() => return LayerState::Off,
            Ok(trial) => trial,
            Err(reason) => return LayerState::Missing(reason.clone()),
        };
        match trial.trouble(layer) {
            None if trial.layers().has(layer) => LayerState::InPlace,
            None => LayerState::Missing("a layer that it needs is missing".to_owned()),
            Some(trouble) => {
                LayerState::Missing(format!("cannot {}: {}", trouble.step, trouble.error()))
            }
        }
    }
}

/// @brief What became of a layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerState {
    /// @brief The target is behind it.
    InPlace,
    /// @brief It is not there, and why.
    Missing(String),
    /// @brief Nobody wants it.
    Off,
}

/// @brief Gives the name of a layer in the texts and in the JSON of a report.
///
/// @param layer The layer.
///
/// @return The name.
#[must_use]
pub const fn layer_name(layer: Layer) -> &'static str {
    match layer {
        Layer::User => "user",
        Layer::Pid => "pid",
        Layer::Network => "network",
        Layer::Mount => "mount",
        Layer::Proc => "proc",
        Layer::Processes => "process_limit",
    }
}

/// @brief Counts the layers in some state.
///
/// @param layers The layers.
///
/// @param is_so The state.
///
/// @return How many.
fn states_of(layers: &[(Layer, LayerState)], is_so: fn(&LayerState) -> bool) -> usize {
    layers.iter().filter(|(_, state)| is_so(state)).count()
}

/// @brief Writes a number, or `none`.
///
/// @param number The number.
///
/// @return The text.
fn or_none(number: Option<u64>) -> String {
    number.map_or_else(|| "none".to_owned(), |number| number.to_string())
}

/// @brief Where a target ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxReport {
    /// @brief What was asked for.
    pub options: SandboxOptions,
    /// @brief What became of each layer.
    pub layers: Vec<(Layer, LayerState)>,
    /// @brief What the target did not see. The temporary directories were empty for it
    /// too.
    ///
    /// @warning A name can hold anything. Escape it before it is shown.
    pub hidden: Vec<PathBuf>,
    /// @brief Whether the directory of this process was hidden, so that the target
    /// started in an empty one.
    pub working_directory_hidden: bool,
    /// @brief The symbolizer that a sanitizer in the target cannot find.
    pub symbolizer_hidden: Option<PathBuf>,
}

impl SandboxReport {
    /// @brief Tells whether a layer is in place.
    ///
    /// @param layer The layer.
    ///
    /// @return Whether the target is behind it.
    #[must_use]
    pub fn has(&self, layer: Layer) -> bool {
        self.layers.contains(&(layer, LayerState::InPlace))
    }

    /// @brief Says in one line what is in place and what is not.
    ///
    /// @return The line, in printable ASCII.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut missing: Vec<(&str, Vec<&str>)> = Vec::new();
        for (layer, state) in &self.layers {
            if let LayerState::Missing(reason) = state {
                let name = layer_name(*layer);
                match missing.iter_mut().find(|(other, _)| other == reason) {
                    Some((_, names)) => names.push(name),
                    None => missing.push((reason, vec![name])),
                }
            }
        }
        if self.options.mode == SandboxMode::Off {
            return "none: it was turned off".to_owned();
        }
        let there: Vec<&str> = self
            .layers
            .iter()
            .filter(|(_, state)| *state == LayerState::InPlace)
            .map(|(layer, _)| layer_name(*layer))
            .collect();
        let mut text = if there.is_empty() {
            "none".to_owned()
        } else {
            there.join(", ")
        };
        for (reason, names) in missing {
            let _ = if there.is_empty() {
                write!(text, ": {reason}")
            } else {
                write!(text, "; no {}: {reason}", names.join(", "))
            };
        }
        if self.has(Layer::Pid) {
            text.push_str("; no process outlives it");
        }
        text
    }

    /// @brief Lists what deserves the look of a person.
    ///
    /// @return One sentence for each problem, in printable ASCII.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut found = Vec::new();
        if self.working_directory_hidden {
            found.push(
                "the working directory is hidden in the sandbox, and the target starts in an empty \
                 one: relative paths among its arguments are not found. Give absolute ones, and \
                 show them with `--sandbox-show PATH`"
                    .to_owned(),
            );
        }
        if let Some(path) = &self.symbolizer_hidden {
            let path = escaped_path(path);
            found.push(format!(
                "the symbolizer {path} is hidden in the sandbox, so a sanitizer gives no names: \
                 use `--sandbox-show {path}`"
            ));
        }
        found
    }
}

/// @brief A sandbox and what there is to say about it.
#[derive(Debug, Clone)]
pub(crate) struct Confined {
    /// @brief The sandbox. `None` if no layer is in place.
    pub(crate) sandbox: Option<Sandbox>,
    /// @brief What is said about it.
    pub(crate) report: SandboxReport,
}

impl Confined {
    /// @brief Hides and shows what the options and the defaults say.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` A path cannot be hidden or shown.
    fn fill(&mut self) -> Result<(), Error> {
        for path in probe::homes().iter().map(PathBuf::as_path) {
            // It is the home of a user without one, and the root cannot be hidden.
            if path.canonicalize().is_ok_and(|path| path != Path::new("/")) {
                self.hide(path)?;
            }
        }
        for path in HIDDEN.map(Path::new) {
            if path.symlink_metadata().is_ok() {
                self.hide(path)?;
            }
        }
        for path in self.report.options.hide.clone() {
            self.hide(&path)?;
        }
        for path in self.report.options.show.clone() {
            self.change(&path, Sandbox::show)?;
        }
        Ok(())
    }

    /// @brief Hides a path.
    ///
    /// @param path The path.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It cannot be hidden.
    pub(crate) fn hide(&mut self, path: &Path) -> Result<(), Error> {
        self.change(path, Sandbox::hide)
    }

    /// @brief Changes what the target sees.
    ///
    /// @param path The path.
    ///
    /// @param how The change.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It is not possible.
    fn change(
        &mut self,
        path: &Path,
        how: fn(&mut Sandbox, &Path) -> io::Result<()>,
    ) -> Result<(), Error> {
        let Some(sandbox) = &mut self.sandbox else {
            return Ok(());
        };
        how(sandbox, path).map_err(|source| Error::SandboxPath {
            path: path.to_owned(),
            source,
        })?;
        self.report.hidden = sandbox.hidden().to_vec();
        Ok(())
    }

    /// @brief Looks at whether what a target needs is hidden.
    ///
    /// @param arguments The arguments of the target.
    ///
    /// @param symbolizer Who gives names to its sanitizer, if it has one.
    ///
    /// @return It, with what there is to say.
    pub(crate) fn about(mut self, arguments: &[Arg], symbolizer: Option<&Symbolizer>) -> Self {
        let Some(sandbox) = &self.sandbox else {
            return self;
        };
        let hides = |path: &Path| {
            let resolved = path.canonicalize();
            sandbox.hides(path) || resolved.is_ok_and(|path| sandbox.hides(&path))
        };
        // Nothing is lost if no argument can be a relative path.
        let relative = arguments.iter().any(
            |argument| matches!(argument, Arg::Literal(word) if Path::new(word).is_relative()),
        );
        self.report.working_directory_hidden = relative && hides(Path::new("."));
        self.report.symbolizer_hidden = match symbolizer {
            Some(Symbolizer::Program(path)) if hides(path) => Some(path.clone()),
            _ => None,
        };
        self
    }
}

/// @brief The sandbox of a run, in the JSON of a report.
#[derive(Debug, Serialize)]
pub(crate) struct InPlace {
    /// @brief `auto`, `require` or `off`.
    mode: &'static str,
    /// @brief What became of each layer.
    layers: Vec<LayerInPlace>,
    /// @brief What the target did not see.
    hidden: Vec<String>,
    /// @brief Most bytes in the temporary directories, if they are its own.
    tmp_size: Option<u64>,
    /// @brief Most processes, if they are limited.
    process_limit: Option<u64>,
}

/// @brief A layer, in the JSON of a report.
#[derive(Debug, Serialize)]
struct LayerInPlace {
    /// @brief Its name.
    name: &'static str,
    /// @brief `in_place`, `missing` or `off`.
    state: &'static str,
    /// @brief Why it is missing.
    reason: Option<String>,
}

impl From<&SandboxReport> for InPlace {
    /// @brief Describes the sandbox.
    ///
    /// @param report The sandbox.
    ///
    /// @return Its serialized form.
    fn from(report: &SandboxReport) -> Self {
        let layers = report.layers.iter().map(|(layer, state)| LayerInPlace {
            name: layer_name(*layer),
            state: match state {
                LayerState::InPlace => "in_place",
                LayerState::Missing(_) => "missing",
                LayerState::Off => "off",
            },
            reason: match state {
                LayerState::Missing(reason) => Some(reason.clone()),
                _ => None,
            },
        });
        Self {
            mode: report.options.mode.name(),
            layers: layers.collect(),
            hidden: report
                .hidden
                .iter()
                .map(|path| escaped_path(path))
                .collect(),
            tmp_size: report
                .has(Layer::Mount)
                .then_some(report.options.temporary_size),
            process_limit: report
                .options
                .processes
                .filter(|_| report.has(Layer::Processes)),
        }
    }
}

#[cfg(test)]
mod tests;
