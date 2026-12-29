/*
 * @file child.rs
 * @brief What the new process does between fork and exec.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief What the new process does between fork and exec.
//!
//! The new process has one thread, and a copy of the memory of a process that
//! had several. A lock that another thread held is locked forever, the one of
//! the allocator included. Everything that needs memory is therefore prepared
//! in [`Child::new`], before the fork, and [`Child::enter`] only makes system
//! calls.

use std::ffi::{CString, NulError, c_char};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::sync::atomic::AtomicPtr;
use std::{fmt, io, ptr};

use rustix::io::FdFlags;
use rustix::process::{Pid, Resource, Rlimit, Signal};

use super::{CoreDumps, Launch, Limits, SpawnError, Word};
use crate::sandbox::landlock::Rules;

/// @brief The only core size limit that stops a dump to a program.
const NO_CORE_DUMP: Rlimit = Rlimit {
    current: Some(1),
    maximum: Some(1),
};

/// @brief Position of the step in the number that reports a failure. Error
/// numbers of the kernel are below 4096.
const STEP_SHIFT: u32 = 16;

/// @brief Something that is applied to the new process before the program is
/// executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protection {
    /// @brief It is killed when the thread that started it ends.
    ParentDeath,
    /// @brief It can gain no privileges by executing a program.
    NoNewPrivileges,
    /// @brief It leaves no core dump.
    CoreDumps,
    /// @brief It has no descriptor other than the ones it was given.
    Descriptors,
    /// @brief It can write no file that is larger than its limit.
    FileSize,
    /// @brief It can reserve no more memory than its limit.
    AddressSpace,
}

impl Protection {
    /// @brief Every protection. The position plus one is its number in a
    /// report.
    const ALL: [Self; 6] = [
        Self::ParentDeath,
        Self::NoNewPrivileges,
        Self::CoreDumps,
        Self::Descriptors,
        Self::FileSize,
        Self::AddressSpace,
    ];
}

impl fmt::Display for Protection {
    /// @brief Writes what the protection does.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ParentDeath => "end with the fuzzer",
            Self::NoNewPrivileges => "no new privileges",
            Self::CoreDumps => "no core dumps",
            Self::Descriptors => "no inherited descriptors",
            Self::FileSize => "the limit on the size of a file",
            Self::AddressSpace => "the limit on memory",
        })
    }
}

/// @brief A step that failed in the new process.
#[derive(Debug)]
pub(crate) enum Failure {
    /// @brief A protection could not be applied.
    Protect(Protection, io::Error),
    /// @brief The rules of Landlock could not be applied.
    Restrict(io::Error),
    /// @brief The program could not be executed.
    Execute(io::Error),
}

impl Failure {
    /// @brief Packs the failure in an error that has only a number.
    ///
    /// The standard library sends the error of the closure to the parent as one
    /// integer. The high half says which step failed, so that the parent does
    /// not have to guess it from the error number.
    ///
    /// @return The packed error. Nothing is allocated.
    pub(crate) fn encode(&self) -> io::Error {
        let (step, error) = match self {
            Self::Protect(protection, error) => (*protection as i32 + 1, error),
            Self::Restrict(error) => (0x7e, error),
            Self::Execute(error) => (0x7f, error),
        };
        let errno = error.raw_os_error().unwrap_or(libc::EIO);
        io::Error::from_raw_os_error(step << STEP_SHIFT | errno)
    }

    /// @brief Unpacks what [`Self::encode`] packed.
    ///
    /// @param error Error of the standard library.
    ///
    /// @return `None` if it does not come from the new process.
    pub(crate) fn decode(error: &io::Error) -> Option<Self> {
        let code = error.raw_os_error()?;
        let source = io::Error::from_raw_os_error(code & ((1 << STEP_SHIFT) - 1));
        match code >> STEP_SHIFT {
            0 => None,
            0x7e => Some(Self::Restrict(source)),
            0x7f => Some(Self::Execute(source)),
            step => {
                let index = usize::try_from(step - 1).ok()?;
                let protection = Protection::ALL.get(index)?;
                Some(Self::Protect(*protection, source))
            }
        }
    }
}

/// @brief Strings in the form that `execve` takes: an array of pointers that
/// ends with a null one.
#[derive(Debug)]
struct Strings {
    /// @brief The strings that the pointers point to.
    _owned: Vec<CString>,
    /// @brief The pointers. They are atomic only because plain pointers cannot
    /// be moved into the closure of the command. The layout is the same.
    pointers: Vec<AtomicPtr<c_char>>,
}

impl Strings {
    /// @brief Prepares the array.
    ///
    /// @param strings The strings.
    ///
    /// @return The array. Moving it does not move the strings.
    fn new(strings: Vec<CString>) -> Self {
        let pointers = strings
            .iter()
            .map(|string| AtomicPtr::new(string.as_ptr().cast_mut()))
            .chain([AtomicPtr::new(ptr::null_mut())])
            .collect();
        Self {
            _owned: strings,
            pointers,
        }
    }

    /// @brief Gives the array to a system call.
    ///
    /// @return Pointer to the first element, valid as long as `self`.
    fn as_ptr(&self) -> *const *const c_char {
        self.pointers.as_ptr().cast()
    }
}

/// @brief Everything that the new process needs, prepared before the fork.
#[derive(Debug)]
pub(super) struct Child {
    /// @brief The process that starts it, and with which it ends. `None` if it goes on.
    parent: Option<Pid>,
    /// @brief Limit of the core size, or `None` to keep the current one.
    core_limit: Option<Rlimit>,
    /// @brief The limits that were asked for: the largest file and the most
    /// memory.
    limits: Limits,
    /// @brief What Landlock denies it, if anything.
    rules: Option<Rules>,
    /// @brief Path of the program.
    program: CString,
    /// @brief The arguments, the name of the program included.
    arguments: Strings,
    /// @brief The environment.
    environment: Strings,
}

impl Child {
    /// @brief Prepares a launch.
    ///
    /// @param launch What to start.
    ///
    /// @param parent PID of this process.
    ///
    /// @return What the new process needs.
    ///
    /// @retval `Err(SpawnError::ZeroByte)` A string has a zero byte.
    ///
    /// @retval `Err(SpawnError::Process(_))` A word names a descriptor that is not
    /// there.
    pub(super) fn new(launch: &Launch, parent: Pid) -> Result<Self, SpawnError> {
        let text = |bytes: &[u8]| CString::new(bytes).map_err(|_| SpawnError::ZeroByte);
        let number = |place: usize| Some(launch.inherit.get(place)?.as_raw_fd());
        let written = |word: &Word| {
            let missing = || SpawnError::Process(io::ErrorKind::InvalidInput.into());
            word.written(number).ok_or_else(missing)
        };
        let program = text(launch.program.as_os_str().as_bytes())?;
        let mut arguments = vec![program.clone()];
        for argument in &launch.args {
            arguments.push(text(written(argument)?.as_bytes())?);
        }
        let mut environment = Vec::new();
        for (name, value) in &launch.env {
            let value = written(value)?;
            environment.push(text(&[name.as_bytes(), b"=", value.as_bytes()].concat())?);
        }
        // A hard limit of 0 cannot be raised, and lowering is not needed.
        let suppress =
            launch.core_dumps == CoreDumps::Suppress && !crate::probe::core_limit_is_zero();
        Ok(Self {
            parent: Some(parent),
            core_limit: suppress.then_some(NO_CORE_DUMP),
            limits: launch.limits,
            rules: None,
            program,
            arguments: Strings::new(arguments),
            environment: Strings::new(environment),
        })
    }

    /// @brief Lets the program go on when the process that starts it ends.
    ///
    /// @return The same child.
    pub(super) fn apart(mut self) -> Self {
        self.parent = None;
        self
    }

    /// @brief Executes another path than the one that the program is told.
    ///
    /// @param path A path to the same program.
    ///
    /// @return The same child.
    ///
    /// @retval `Err(_)` The path has a zero byte.
    pub(super) fn through(mut self, path: &std::path::Path) -> Result<Self, NulError> {
        self.program = CString::new(path.as_os_str().as_bytes())?;
        Ok(self)
    }

    /// @brief Restricts the program with Landlock.
    ///
    /// @param rules The rules. `None` is no restriction.
    ///
    /// @return The same child.
    pub(super) fn under(mut self, rules: Option<Rules>) -> Self {
        self.rules = rules;
        self
    }

    /// @brief Protects the new process and executes the program.
    ///
    /// @param inherit Descriptors that stay open.
    ///
    /// @return Why it failed. If it succeeds, it does not return.
    ///
    /// @pre It runs in the new process, after the standard library has set the
    /// process group and the standard descriptors.
    pub(super) fn enter(&self, inherit: &[OwnedFd]) -> io::Error {
        match self.protect(inherit) {
            Err(failure) => failure.encode(),
            Ok(()) => Failure::Execute(self.execute()).encode(),
        }
    }

    /// @brief Applies the protections.
    ///
    /// @param inherit Descriptors that stay open.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` One of them could not be applied.
    fn protect(&self, inherit: &[OwnedFd]) -> Result<(), Failure> {
        let failed = |protection| move |error: io::Error| Failure::Protect(protection, error);

        if self.parent.is_some() {
            rustix::process::set_parent_process_death_signal(Some(Signal::KILL))
                .map_err(|error| failed(Protection::ParentDeath)(error.into()))?;
            // If the parent ended before the line above, its death was not
            // announced and never will be.
            if rustix::process::getppid() != self.parent {
                let error = io::Error::from_raw_os_error(libc::ESRCH);
                return Err(failed(Protection::ParentDeath)(error));
            }
        }

        rustix::thread::set_no_new_privs(true)
            .map_err(|error| failed(Protection::NoNewPrivileges)(error.into()))?;

        if let Some(limit) = self.core_limit {
            rustix::process::setrlimit(Resource::Core, limit)
                .map_err(|error| failed(Protection::CoreDumps)(error.into()))?;
        }
        for (resource, maximum, protection) in [
            (Resource::Fsize, self.limits.file_size, Protection::FileSize),
            (
                Resource::As,
                self.limits.address_space,
                Protection::AddressSpace,
            ),
        ] {
            // The hard limit too, or the target could raise its own.
            if maximum.is_some() {
                let limit = Rlimit {
                    current: maximum,
                    maximum,
                };
                rustix::process::setrlimit(resource, limit)
                    .map_err(|error| failed(protection)(error.into()))?;
            }
        }

        // The descriptors that this program opens are closed by exec. The ones
        // that it inherited from whoever started it may not be.
        close_on_exec_from(3).map_err(failed(Protection::Descriptors))?;
        for descriptor in inherit {
            rustix::io::fcntl_setfd(descriptor, FdFlags::empty())
                .map_err(|error| failed(Protection::Descriptors)(error.into()))?;
        }
        // The last one. The kernel demands that no privilege can be gained, and the
        // descriptor of the rules is among the ones that are closed.
        if let Some(rules) = &self.rules {
            rules.apply().map_err(Failure::Restrict)?;
        }
        Ok(())
    }

    /// @brief Executes the program.
    ///
    /// @return Why the kernel refused.
    fn execute(&self) -> io::Error {
        // SAFETY: The path is a C string, and both arrays end with a null
        // pointer and point to C strings that `self` owns.
        unsafe {
            libc::execve(
                self.program.as_ptr(),
                self.arguments.as_ptr(),
                self.environment.as_ptr(),
            )
        };
        io::Error::last_os_error()
    }
}

/// @brief Marks all descriptors from a number on to be closed by exec.
///
/// @param first The first one.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel is older than 5.11 or a filter forbids the call.
fn close_on_exec_from(first: libc::c_uint) -> io::Result<()> {
    // SAFETY: The call takes three integers. With this flag it closes nothing
    // now, so no descriptor that is in use becomes invalid.
    let result = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use super::*;

    #[test]
    fn a_failure_survives_the_trip_through_one_number() {
        for protection in Protection::ALL {
            let sent = Failure::Protect(protection, io::Error::from_raw_os_error(libc::EPERM));
            let Some(Failure::Protect(received, error)) = Failure::decode(&sent.encode()) else {
                panic!("{protection:?} was not decoded");
            };
            assert_eq!(received, protection);
            assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        }
        let sent = Failure::Restrict(io::Error::from_raw_os_error(libc::E2BIG));
        assert!(matches!(
            Failure::decode(&sent.encode()),
            Some(Failure::Restrict(error)) if error.raw_os_error() == Some(libc::E2BIG)
        ));
        let sent = Failure::Execute(io::Error::from_raw_os_error(libc::ENOENT));
        assert!(matches!(
            Failure::decode(&sent.encode()),
            Some(Failure::Execute(error)) if error.raw_os_error() == Some(libc::ENOENT)
        ));
    }

    #[test]
    fn an_error_from_elsewhere_is_not_a_failure_of_the_child() {
        for error in [
            io::Error::from_raw_os_error(libc::EAGAIN),
            io::Error::from_raw_os_error(9 << STEP_SHIFT),
            io::Error::other("no number"),
        ] {
            assert!(Failure::decode(&error).is_none(), "{error:?}");
        }
    }

    /// @brief Limits that no test of this process reaches, because they stay.
    const LIMITS: Limits = Limits {
        file_size: Some(1 << 40),
        address_space: Some(1 << 46),
    };

    /// @brief Describes a launch whose program does not exist.
    fn launch() -> Launch {
        Launch {
            program: "/nonexistent/program".into(),
            args: vec!["a".into()],
            env: vec![("A".into(), "b".into())],
            stdin: None,
            stdout: None,
            stderr: File::open("/dev/null").unwrap().into(),
            inherit: Vec::new(),
            core_dumps: CoreDumps::Suppress,
            limits: LIMITS,
        }
    }

    /// @brief Runs in this process what is meant for a new one, and withdraws
    /// the only effect that could end the test: the request to be killed.
    fn enter(parent: Pid, inherit: &[OwnedFd]) -> Failure {
        let error = Child::new(&launch(), parent).unwrap().enter(inherit);
        rustix::process::set_parent_process_death_signal(None).unwrap();
        Failure::decode(&error).unwrap()
    }

    #[test]
    fn every_protection_is_in_place_when_the_program_is_executed() {
        let inherit = [OwnedFd::from(File::open("/dev/null").unwrap())];
        // As if this process had inherited it.
        let stray = File::open("/dev/null").unwrap();
        rustix::io::fcntl_setfd(&stray, FdFlags::empty()).unwrap();

        let failure = enter(rustix::process::getppid().unwrap(), &inherit);
        assert!(
            matches!(&failure, Failure::Execute(error) if error.raw_os_error() == Some(libc::ENOENT)),
            "{failure:?}"
        );
        assert!(rustix::thread::no_new_privs().unwrap());
        assert_eq!(rustix::process::getrlimit(Resource::Core), NO_CORE_DUMP);
        // Soft and hard, or the target could raise them.
        for (resource, maximum) in [
            (Resource::Fsize, LIMITS.file_size),
            (Resource::As, LIMITS.address_space),
        ] {
            let current = maximum;
            assert_eq!(
                rustix::process::getrlimit(resource),
                Rlimit { current, maximum }
            );
        }
        assert_eq!(crate::probe::hard_limits(), LIMITS);
        let flags = |descriptor| rustix::io::fcntl_getfd(descriptor).unwrap();
        assert_eq!(flags(&inherit[0]), FdFlags::empty());
        assert_eq!(flags(&OwnedFd::from(stray)), FdFlags::CLOEXEC);
    }

    #[test]
    fn a_child_of_another_process_refuses_to_start() {
        // No process is its own parent, so to the child its parent is gone.
        let failure = enter(rustix::process::getpid(), &[]);
        assert!(
            matches!(&failure, Failure::Protect(Protection::ParentDeath, error)
                if error.raw_os_error() == Some(libc::ESRCH)),
            "{failure:?}"
        );
    }

    #[test]
    fn every_protection_has_a_name() {
        let names: std::collections::BTreeSet<String> =
            Protection::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(names.len(), Protection::ALL.len());
        let error = super::super::SpawnError::Protect {
            protection: Protection::CoreDumps,
            source: io::ErrorKind::PermissionDenied.into(),
        };
        assert_eq!(
            error.to_string(),
            "the new process could not be protected: no core dumps"
        );
        assert!(std::error::Error::source(&error).is_some());
    }
}
