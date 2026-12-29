/*
 * @file sandbox.rs
 * @brief Where a target runs: its namespaces, what it sees, and who starts it there.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Where a target runs: its namespaces, what it sees, and who starts it there.
//!
//! A target in a sandbox has three processes above it (ADR 0015):
//!
//! ```text
//! fuzzer ── A, the launcher ── B, process 1 of the namespace ── C, the target
//! ```
//!
//! A is a program that is executed for this, and never a copy of the fuzzer. It
//! creates the namespaces and prepares the files. B only waits, because process 1
//! ignores the signals that it sends to itself, and a target there would not die of
//! its own `abort`. A ends as C ended, so whoever waits for A reads the verdict from
//! its own child.
//!
//! A [`Sandbox`] says what is wanted. [`Supervisor::within`] starts targets in it,
//! [`probe()`] finds out which layers this machine allows, and [`enter`] is the
//! launcher, which a program calls before anything else in its `main`.
//!
//! Landlock is one more layer, which needs no namespace. With it C can write only in
//! its temporary directories and in what the user names. Where nothing can be mounted
//! it hides files too, and C gets one temporary directory of its own.
//!
//! The fuzzer itself is confined too, if it asks for it: [`confine_engine`] takes from it
//! what it does not need, and an [`Auxiliary`] process, which it creates before, starts
//! the launchers then.
//!
//! What a layer does not do is in `docs/threat-model.md`.
//!
//! [`Supervisor::within`]: crate::spawn::Supervisor::within
//! [`Auxiliary`]: crate::auxiliary::Auxiliary

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::{fmt, io};

use crate::auxiliary::Auxiliary;
use crate::spawn::Word;

pub(crate) mod landlock;
mod launcher;
mod link;
mod mounts;
mod order;
pub(crate) mod scratch;
pub(crate) mod template;
mod trial;

pub use landlock::{Denial, Landlock, confine_engine};
pub(crate) use launcher::descriptors;
pub use launcher::enter;
pub(crate) use link::{Ending, Link, Message};
pub(crate) use order::{FIRST_INHERITED, Order};
pub use trial::{Trial, probe};

/// @brief First argument of the launcher. It is private: only this crate starts a
/// program with it.
pub(crate) const ENTRY: &str = "__splicefuzz-launcher";

/// @brief Gives the environment of the launcher.
///
/// @return Nothing. The launcher reads no variable.
#[cfg(not(coverage))]
pub(crate) const fn environment() -> Vec<(OsString, Word)> {
    Vec::new()
}

/// @brief Gives the environment of the launcher in a program that counts its coverage.
///
/// @return Where the counters go.
///
/// @note There are thousands of launchers in a run of the tests. With the number of the
/// process in the name, each would leave a file, and writing them takes longer than the
/// deadlines of some tests. Without it they add to the same few.
#[cfg(coverage)]
pub(crate) fn environment() -> Vec<(OsString, Word)> {
    let name = "LLVM_PROFILE_FILE";
    let file = std::env::var(name).ok();
    let shared = file.map(|file| (name.into(), file.replace("%p", "launcher").into()));
    shared.into_iter().collect()
}

/// @brief The directories for temporary files, which a target gets empty.
const TEMPORARY: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];

/// @brief One independent part of the confinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// @brief A user namespace with the same user in it and no capability. It is the
    /// condition of all the others.
    User,
    /// @brief A PID namespace: the target sees and reaches only its own processes,
    /// and all of them end with it.
    Pid,
    /// @brief A network namespace without a working interface.
    Network,
    /// @brief A mount namespace: directories are hidden, and the temporary ones are
    /// new and have a size.
    Mount,
    /// @brief A `/proc` with only the processes of the namespace. It needs
    /// [`Layer::Pid`] and [`Layer::Mount`]. With it, no other user namespace can be
    /// created inside.
    Proc,
    /// @brief A limit on the number of processes that counts only the ones of the
    /// namespace.
    Processes,
    /// @brief An IPC namespace: the target finds none of the System V objects and of
    /// the message queues of the host.
    Ipc,
    /// @brief [`Landlock`]: the target writes only where it is allowed, and is denied
    /// what [`Landlock::denials`] lists. It needs no other layer.
    Landlock,
}

impl Layer {
    /// @brief Every layer. A layer comes after the ones that it needs.
    pub const ALL: [Self; 8] = [
        Self::User,
        Self::Pid,
        Self::Network,
        Self::Mount,
        Self::Proc,
        Self::Processes,
        Self::Ipc,
        Self::Landlock,
    ];

    /// @brief Gives the bit of the layer in a set.
    ///
    /// @return The bit.
    const fn bit(self) -> u8 {
        1 << self as u8
    }

    /// @brief Gives the layers that this one needs.
    ///
    /// @return They can be used without this one, and this one not without them.
    #[must_use]
    pub const fn needs(self) -> Layers {
        Layers(match self {
            Self::User | Self::Landlock => 0,
            Self::Pid | Self::Network | Self::Mount | Self::Processes | Self::Ipc => {
                Self::User.bit()
            }
            Self::Proc => Self::User.bit() | Self::Pid.bit() | Self::Mount.bit(),
        })
    }
}

/// @brief A set of layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Layers(u8);

impl Layers {
    /// @brief Tells whether a layer is in the set.
    ///
    /// @param layer The layer.
    ///
    /// @return Whether it is.
    #[must_use]
    pub const fn has(self, layer: Layer) -> bool {
        self.0 & layer.bit() != 0
    }

    /// @brief Adds a layer.
    ///
    /// @param layer The layer.
    ///
    /// @return The set with it. If a layer that it needs is missing, the set is as it
    /// was.
    #[must_use]
    pub const fn with(self, layer: Layer) -> Self {
        let needs = layer.needs().0;
        if self.0 & needs == needs {
            Self(self.0 | layer.bit())
        } else {
            self
        }
    }

    /// @brief Tells whether there is no layer.
    ///
    /// @return Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// @brief Reads a set from a number.
    ///
    /// @param bits The number.
    ///
    /// @return The set, or `None` if the number has a bit without a layer, or a layer
    /// without one that it needs.
    fn from_bits(bits: u8) -> Option<Self> {
        let all = Layer::ALL
            .into_iter()
            .filter(|layer| bits & layer.bit() != 0)
            .fold(Self::default(), Self::with);
        (all.0 == bits).then_some(all)
    }
}

/// @brief What hides files from a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hiding {
    /// @brief Mounts: what is hidden is an empty directory, and the temporary
    /// directories are new.
    Mounts,
    /// @brief Landlock, where nothing can be mounted. What is hidden cannot be read, but
    /// that it exists can be found out. The temporary directories of the host are
    /// hidden too, and the target gets one of its own, which `TMPDIR` names.
    Landlock,
}

/// @brief What a target can use and see.
///
/// @invariant Nothing that is hidden or shown is in something that can be written.
///
/// @invariant Every path is absolute, exists, and has no symbolic link, as
/// [`std::fs::canonicalize`] gives it. The launcher follows no link in them, so one
/// that somebody puts there later is an error and moves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sandbox {
    /// @brief The program that calls [`enter`]. `/proc/self/exe` is this one.
    launcher: PathBuf,
    /// @brief The layers that are used. One that fails stops the start.
    layers: Layers,
    /// @brief The directories for temporary files.
    temporary: Vec<PathBuf>,
    /// @brief Most bytes in all of them together.
    temporary_size: u64,
    /// @brief What is empty for the target.
    hidden: Vec<PathBuf>,
    /// @brief What is there again, read-only, although it is in a hidden directory.
    shown: Vec<PathBuf>,
    /// @brief What the target can write, besides its temporary directories.
    writable: Vec<PathBuf>,
    /// @brief What the kernel had when this was made. `None` without
    /// [`Layer::Landlock`].
    landlock: Option<Landlock>,
    /// @brief Most processes and threads of the target at the same time.
    processes: Option<u64>,
    /// @brief The process that starts the targets, if it is not the one that has this.
    auxiliary: Option<Auxiliary>,
}

impl Sandbox {
    /// @brief Describes a sandbox that hides nothing yet, except what is in the
    /// directories for temporary files.
    ///
    /// @param launcher The program that calls [`enter`]. `/proc/self/exe` is this one.
    ///
    /// @param layers The layers. Each has to work here, as [`probe()`] tells.
    ///
    /// @param temporary_size Most bytes in all the temporary directories together.
    ///
    /// @param processes Most processes and threads of the target at the same time.
    /// Without [`Layer::Processes`] it is not used.
    ///
    /// @return The sandbox.
    #[must_use]
    pub fn new(
        launcher: PathBuf,
        layers: Layers,
        temporary_size: u64,
        processes: Option<u64>,
    ) -> Self {
        let mut temporary: Vec<PathBuf> = Vec::new();
        for path in TEMPORARY {
            // One that is not there cannot be used by the target either.
            if let Ok(path) = Path::new(path).canonicalize()
                && !temporary.contains(&path)
            {
                temporary.push(path);
            }
        }
        Self {
            launcher,
            layers,
            temporary,
            temporary_size,
            hidden: Vec::new(),
            shown: Vec::new(),
            writable: Vec::new(),
            landlock: Some(Layer::Landlock)
                .filter(|layer| layers.has(*layer))
                .and_then(|_| Landlock::of_this_kernel()),
            processes,
            auxiliary: None,
        }
    }

    /// @brief Leaves the start of the targets to an auxiliary process.
    ///
    /// @param auxiliary The process. It knows this sandbox as it was when the process
    /// was created, so what is hidden, shown or written cannot change after this.
    ///
    /// @return The sandbox.
    #[must_use]
    pub fn started_by(mut self, auxiliary: Auxiliary) -> Self {
        self.auxiliary = Some(auxiliary);
        self
    }

    /// @brief Gives the process that starts the targets.
    ///
    /// @return `None` if it is the one that has this.
    #[must_use]
    pub const fn auxiliary(&self) -> Option<&Auxiliary> {
        self.auxiliary.as_ref()
    }

    /// @brief Refuses a change that nobody would notice.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` An auxiliary process starts the targets.
    fn can_change(&self) -> io::Result<()> {
        match self.auxiliary {
            Some(_) => Err(io::ErrorKind::InvalidInput.into()),
            None => Ok(()),
        }
    }

    /// @brief Hides a directory or a file.
    ///
    /// @param path What to hide. Links in it are followed now, and never again.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It does not exist, or with the kind
    /// [`io::ErrorKind::InvalidInput`] it is the root or in `/proc`, which cannot be
    /// hidden, or in something that can be written.
    pub fn hide(&mut self, path: &Path) -> io::Result<()> {
        self.can_change()?;
        let path = path.canonicalize()?;
        if is_special(&path) || self.is_writable(&path) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if !self.hidden.contains(&path) {
            self.hidden.push(path);
        }
        Ok(())
    }

    /// @brief Puts something of a hidden directory back, read-only.
    ///
    /// @param path What to show. Links in it are followed now, and never again. What
    /// was hidden or temporary with the same path is no longer that. It must have no
    /// other mount in it, or the start fails.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It does not exist, or with the kind
    /// [`io::ErrorKind::InvalidInput`] it is in something that can be written.
    pub fn show(&mut self, path: &Path) -> io::Result<()> {
        self.can_change()?;
        let path = path.canonicalize()?;
        if self.is_writable(&path) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.hidden.retain(|hidden| *hidden != path);
        self.temporary.retain(|temporary| *temporary != path);
        if !self.shown.contains(&path) {
            self.shown.push(path);
        }
        Ok(())
    }

    /// @brief Lets the target write in something, and puts it back if it is hidden.
    ///
    /// @param path A file or a directory. Links in it are followed now, and never
    /// again. What was hidden, temporary or shown with the same path is no longer that.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It does not exist, or with the kind
    /// [`io::ErrorKind::InvalidInput`] it is the root, in `/proc`, or has something in
    /// it that is hidden, temporary or shown.
    ///
    /// @note Without [`Layer::Landlock`] the target can write in everything that is
    /// not hidden, and this only puts it back.
    pub fn allow_writing(&mut self, path: &Path) -> io::Result<()> {
        self.can_change()?;
        let path = path.canonicalize()?;
        let shown = self.shown.iter().map(PathBuf::as_path);
        let holds_another = self
            .covering()
            .chain(shown)
            .any(|other| other != path && other.starts_with(&path));
        if is_special(&path) || holds_another {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for list in [&mut self.hidden, &mut self.temporary, &mut self.shown] {
            list.retain(|other| *other != path);
        }
        if !self.writable.contains(&path) {
            self.writable.push(path);
        }
        Ok(())
    }

    /// @brief Tells whether a path is in something that can be written.
    ///
    /// @param path The path.
    ///
    /// @return Whether it is, or is that itself.
    fn is_writable(&self, path: &Path) -> bool {
        self.writable.iter().any(|other| path.starts_with(other))
    }

    /// @brief Gives the layers.
    ///
    /// @return The layers.
    #[must_use]
    pub const fn layers(&self) -> Layers {
        self.layers
    }

    /// @brief Gives what the kernel has, if it is used.
    ///
    /// @return `None` without [`Layer::Landlock`].
    #[must_use]
    pub const fn landlock(&self) -> Option<Landlock> {
        self.landlock
    }

    /// @brief Tells what hides files.
    ///
    /// @return `None` if nothing does.
    #[must_use]
    pub const fn hiding(&self) -> Option<Hiding> {
        if self.layers.has(Layer::Mount) {
            Some(Hiding::Mounts)
        } else if self.layers.has(Layer::Landlock) {
            Some(Hiding::Landlock)
        } else {
            None
        }
    }

    /// @brief Tells whether a target that is started again finds something new.
    ///
    /// @return Whether its processes or its temporary files are its own.
    #[must_use]
    pub const fn is_renewable(&self) -> bool {
        self.layers.has(Layer::Pid) || self.hiding().is_some()
    }

    /// @brief Gives what is hidden, apart from the temporary directories.
    ///
    /// @return The paths. Nothing if [`Sandbox::hiding`] is nothing.
    #[must_use]
    pub fn hidden(&self) -> &[PathBuf] {
        if self.hiding().is_some() {
            &self.hidden
        } else {
            &[]
        }
    }

    /// @brief Gives what the target can write besides its temporary directories.
    ///
    /// @return The paths.
    #[must_use]
    pub fn writable(&self) -> &[PathBuf] {
        &self.writable
    }

    /// @brief Gives the directories for temporary files, in which the target does not
    /// find what the host has there.
    ///
    /// @return The paths. Nothing if [`Sandbox::hiding`] is nothing.
    #[must_use]
    pub fn temporary(&self) -> &[PathBuf] {
        if self.hiding().is_some() {
            &self.temporary
        } else {
            &[]
        }
    }

    /// @brief Tells whether a path is missing for the target.
    ///
    /// @param path An absolute path without links.
    ///
    /// @return Whether the closest directory above it that the sandbox changes is a
    /// hidden or a temporary one.
    #[must_use]
    pub fn hides(&self, path: &Path) -> bool {
        self.hiding().is_some() && mounts::is_covered(path, self)
    }

    /// @brief Lists what is hidden, with the temporary directories.
    ///
    /// @return The paths, whatever the layers are.
    fn covering(&self) -> impl Iterator<Item = &Path> {
        let all = self.temporary.iter().chain(&self.hidden);
        all.map(PathBuf::as_path)
    }

    /// @brief Lists the directories above what is hidden.
    ///
    /// @return Each one as often as there is something hidden below it, always in the
    /// same order.
    fn above(&self) -> impl Iterator<Item = &Path> {
        self.covering().flat_map(|path| path.ancestors().skip(1))
    }

    /// @brief Gives the number of a directory above something hidden.
    ///
    /// @param directory The directory.
    ///
    /// @return What [`Sandbox::path`] reads, or zero if it is not one.
    fn number_of(&self, directory: &Path) -> u16 {
        let place = self.above().position(|path| path == directory);
        let number = place.map(|place| self.named().count() + place + 1);
        number
            .and_then(|number| u16::try_from(number).ok())
            .unwrap_or(0)
    }

    /// @brief Lists the paths that somebody asked for.
    ///
    /// @return The paths. The first one has the number 1.
    fn named(&self) -> impl Iterator<Item = &Path> {
        let all = self.temporary.iter().chain(&self.hidden).chain(&self.shown);
        all.chain(&self.writable).map(PathBuf::as_path)
    }

    /// @brief Gives the program of the launcher.
    ///
    /// @return Its path.
    pub(crate) fn launcher(&self) -> &Path {
        &self.launcher
    }

    /// @brief Names what a failure is about.
    ///
    /// @param index The number that came with the failure.
    ///
    /// @return The path, or `None` if it is about no path.
    pub(crate) fn path(&self, index: u16) -> Option<&Path> {
        let index = usize::from(index).checked_sub(1)?;
        self.named().chain(self.above()).nth(index)
    }
}

/// @brief Tells whether a path can be neither hidden nor written.
///
/// @param path An absolute path without links.
///
/// @return Whether it is the root or in `/proc`.
fn is_special(path: &Path) -> bool {
    path == Path::new("/") || path.starts_with("/proc")
}

/// @brief A step of the launcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Confinement {
    /// @brief Reading what it was told to do.
    Order,
    /// @brief Being a process with one thread.
    Alone,
    /// @brief Creating the namespaces.
    Namespaces,
    /// @brief Mapping the user and the group.
    Identity,
    /// @brief Ending with the process above.
    ParentDeath,
    /// @brief Separating the mounts from the ones of the host.
    Private,
    /// @brief Finding the program.
    Program,
    /// @brief Mounting the temporary directories.
    Temporary,
    /// @brief Hiding a path.
    Hide,
    /// @brief Showing a path.
    Show,
    /// @brief Finding the working directory.
    WorkingDirectory,
    /// @brief Mounting a new `/proc`.
    Proc,
    /// @brief Forbidding user namespaces inside this one.
    Nested,
    /// @brief Giving up the capabilities.
    Capabilities,
    /// @brief Being closed to the target.
    Closed,
    /// @brief Limiting the number of processes.
    Processes,
    /// @brief Creating a process.
    Fork,
    /// @brief Preparing to wait for the target.
    Wait,
    /// @brief Putting back a path that can be written.
    Writable,
    /// @brief Finding a Landlock that can be used.
    Landlock,
    /// @brief Creating the rules of Landlock.
    Rules,
    /// @brief Allowing something in the rules.
    Allow,
    /// @brief Allowing one by one what is next to something hidden.
    Crowded,
    /// @brief Applying the rules.
    Restrict,
    /// @brief Creating the temporary directory of a target where nothing is mounted.
    Scratch,
}

impl Confinement {
    /// @brief Every step. The position is its number in a message.
    pub const ALL: [Self; 25] = [
        Self::Order,
        Self::Alone,
        Self::Namespaces,
        Self::Identity,
        Self::ParentDeath,
        Self::Private,
        Self::Program,
        Self::Temporary,
        Self::Hide,
        Self::Show,
        Self::WorkingDirectory,
        Self::Proc,
        Self::Nested,
        Self::Capabilities,
        Self::Closed,
        Self::Processes,
        Self::Fork,
        Self::Wait,
        Self::Writable,
        Self::Landlock,
        Self::Rules,
        Self::Allow,
        Self::Crowded,
        Self::Restrict,
        Self::Scratch,
    ];
}

impl fmt::Display for Confinement {
    /// @brief Writes what the step does.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Order => "read the order",
            Self::Alone => "be a process with one thread",
            Self::Namespaces => "create the namespaces",
            Self::Identity => "map the user",
            Self::ParentDeath => "end with the fuzzer",
            Self::Private => "separate the mounts",
            Self::Program => "find the program",
            Self::Temporary => "mount a temporary directory",
            Self::Hide => "hide a path",
            Self::Show => "show a path",
            Self::WorkingDirectory => "enter the working directory",
            Self::Proc => "mount a new /proc",
            Self::Nested => "forbid more user namespaces",
            Self::Capabilities => "give up the capabilities",
            Self::Closed => "close the launcher to the target",
            Self::Processes => "limit the number of processes",
            Self::Fork => "create a process",
            Self::Wait => "prepare to wait for the target",
            Self::Writable => "make a path writable",
            Self::Landlock => "find Landlock with ABI 3, the first that denies truncating a file",
            Self::Rules => "create the rules of Landlock",
            Self::Allow => "allow a path with Landlock",
            Self::Crowded => "hide a path with Landlock in a directory with more than 4096 entries",
            Self::Restrict => "apply the rules of Landlock",
            Self::Scratch => "create a temporary directory for the target",
        })
    }
}

/// @brief A step of the launcher that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trouble {
    /// @brief The step.
    pub step: Confinement,
    /// @brief What it is about, as [`Sandbox::path`] reads it. Zero is nothing.
    pub(crate) index: u16,
    /// @brief The error number of the kernel.
    pub errno: i32,
}

impl Trouble {
    /// @brief Gives the error of the system.
    ///
    /// @return The error.
    #[must_use]
    pub fn error(self) -> io::Error {
        io::Error::from_raw_os_error(self.errno)
    }
}

/// @brief Names the step that failed.
///
/// @param step The step.
///
/// @return A function that describes the failure. An error without a number becomes
/// `EIO`.
fn failed<E: Into<io::Error>>(step: Confinement) -> impl FnOnce(E) -> Trouble {
    about(step, 0)
}

/// @brief Names the step that failed, and what it is about.
///
/// @param step The step.
///
/// @param index What it is about.
///
/// @return A function that describes the failure.
fn about<E: Into<io::Error>>(step: Confinement, index: u16) -> impl FnOnce(E) -> Trouble {
    move |error| Trouble {
        step,
        index,
        errno: error.into().raw_os_error().unwrap_or(libc::EIO),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_layer_is_only_used_with_what_it_needs() {
        let none = Layers::default();
        assert!(none.is_empty());
        for layer in Layer::ALL {
            // Landlock and the namespace of the user need nothing.
            let alone = matches!(layer, Layer::User | Layer::Landlock);
            assert_eq!(none.with(layer) != none, alone, "{layer:?}");
        }
        let user = none.with(Layer::User);
        assert!(user.has(Layer::User) && !user.is_empty());
        assert!(!user.with(Layer::Pid).with(Layer::Proc).has(Layer::Proc));
        let all = Layer::ALL.into_iter().fold(none, Layers::with);
        assert!(Layer::ALL.into_iter().all(|layer| all.has(layer)));
        // Of all the numbers, only the sets that can be used are read.
        let read = (0..=u8::MAX).filter_map(Layers::from_bits).count();
        // Without a user namespace, Landlock or nothing. With one, `proc` needs both
        // `pid` and `mount`, and the other three are free.
        assert_eq!(read, 2 + (3 + 2) * 2 * 2 * 2 * 2);
    }

    #[test]
    fn what_is_shown_is_not_hidden_and_the_root_cannot_be() {
        let layers = Layers::default().with(Layer::User).with(Layer::Mount);
        let mut sandbox = Sandbox::new("/proc/self/exe".into(), layers, 1 << 20, None);
        for path in ["/", "/usr/..", "/proc", "/proc/sys"] {
            let error = sandbox.hide(path.as_ref()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path}");
        }
        assert!(sandbox.hide("/nonexistent".as_ref()).is_err());
        assert!(sandbox.show("/nonexistent".as_ref()).is_err());
        for _ in 0..2 {
            sandbox.hide("/usr".as_ref()).unwrap();
            sandbox.hide("/etc".as_ref()).unwrap();
        }
        assert_eq!(sandbox.hidden().len(), 2);
        assert!(sandbox.hides("/usr/share".as_ref()));
        for _ in 0..2 {
            sandbox.show("/usr/share".as_ref()).unwrap();
            sandbox.show("/etc".as_ref()).unwrap();
        }
        assert_eq!(sandbox.hidden(), [PathBuf::from("/usr")]);
        for (path, hidden) in [
            ("/usr", true),
            ("/usr/lib/x", true),
            ("/usr/share", false),
            ("/usr/share/x", false),
            ("/etc/passwd", false),
            ("/tmp/x", true),
            ("/", false),
        ] {
            assert_eq!(sandbox.hides(path.as_ref()), hidden, "{path}");
        }
        let count = u16::try_from(sandbox.temporary().len()).unwrap();
        assert_eq!(sandbox.path(0), None);
        assert_eq!(sandbox.path(count + 1), Some(Path::new("/usr")));
        assert_eq!(sandbox.path(count + 2), Some(Path::new("/usr/share")));
        // What follows are the directories above them, as often as they are above one.
        assert_eq!(sandbox.path(count + 4), Some(Path::new("/")));
        assert_eq!(
            sandbox.path(sandbox.number_of("/var".as_ref())),
            Some(Path::new("/var"))
        );
        assert_eq!(sandbox.number_of("/srv".as_ref()), 0);
        assert_eq!(sandbox.path(u16::MAX), None);

        // Without the layer it hides nothing, and does not say that it does.
        sandbox.layers = Layers::default().with(Layer::User);
        assert!(!sandbox.hides("/usr".as_ref()));
        assert!(sandbox.hidden().is_empty() && sandbox.temporary().is_empty());
        assert_eq!(sandbox.hiding(), None);
        // Landlock hides the same.
        sandbox.layers = Layers::default().with(Layer::Landlock);
        assert_eq!(sandbox.hiding(), Some(Hiding::Landlock));
        assert!(sandbox.hides("/usr".as_ref()));
    }

    #[test]
    fn what_can_be_written_has_nothing_in_it_that_is_hidden_or_shown() {
        let layers = Layers::default().with(Layer::User).with(Layer::Mount);
        let mut sandbox = Sandbox::new("/proc/self/exe".into(), layers, 1 << 20, None);
        sandbox.hide("/usr/share".as_ref()).unwrap();
        sandbox.show("/etc/passwd".as_ref()).unwrap();
        for path in ["/", "/usr/..", "/proc", "/proc/sys", "/usr", "/etc"] {
            let error = sandbox.allow_writing(path.as_ref()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path}");
        }
        assert!(sandbox.allow_writing("/nonexistent".as_ref()).is_err());
        assert_eq!(sandbox.writable(), [] as [PathBuf; 0]);
        for _ in 0..2 {
            sandbox.allow_writing("/usr/share".as_ref()).unwrap();
        }
        sandbox.allow_writing("/etc/passwd".as_ref()).unwrap();
        assert!(sandbox.hidden().is_empty() && sandbox.shown.is_empty());
        assert_eq!(sandbox.writable().len(), 2);
        assert!(!sandbox.hides("/usr/share".as_ref()));
        for inside in ["/usr/share", "/etc/passwd"] {
            let error = sandbox.hide(inside.as_ref()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let error = sandbox.show(inside.as_ref()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
        // Above it is no problem: it is put back.
        sandbox.hide("/usr".as_ref()).unwrap();
        assert!(!sandbox.hides("/usr/share/x".as_ref()));
        assert!(sandbox.hides("/usr/lib".as_ref()));
        let last = u16::try_from(sandbox.named().count()).unwrap();
        assert_eq!(sandbox.path(last), Some(Path::new("/etc/passwd")));
    }

    #[test]
    fn every_step_has_a_name() {
        let names: std::collections::BTreeSet<String> =
            Confinement::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(names.len(), Confinement::ALL.len());
        let trouble = failed(Confinement::Proc)(io::Error::other("no number"));
        assert_eq!(trouble.error().raw_os_error(), Some(libc::EIO));
    }
}
