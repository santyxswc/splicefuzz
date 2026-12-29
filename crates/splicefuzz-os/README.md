# splicefuzz-os

What [splicefuzz](https://github.com/santyxswc/splicefuzz) asks of Linux. On any other operating system the crate is empty.

* `memfd`: an input that the target can read and not change, one that is written again for each execution, and a file of limited size that receives its standard error.
* `spawn`: starting a target with limits on what it uses, waiting for it with a deadline, and ending what it left behind.
* `shared`: memory that the target writes, which is copied out and never seen as a slice, and in which this process can leave a word, and memory for its input, which only this process can write.
* `channel`: messages of a fixed size to a target and back. Reading has a deadline, and writing does not wait.
* `tool`: running a program that the user trusts, such as a compiler, until it ends or the user stops it.
* `probe`: what the kernel and the host offer.
* `file`: reading a file that can be a trap, finding a program, and looking for names in one.
* `directory`: an open directory that no later change of a path can redirect, and files that appear in it complete or not at all.
* `signal`: SIGINT and SIGTERM as a flag that says that somebody wants to stop.
* `random`: a random number from the kernel.

```rust
use std::time::Duration;

use splicefuzz_os::memfd::CappedCapture;
use splicefuzz_os::spawn::{CoreDumps, Exit, Launch, Limits, Supervisor};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let capture = CappedCapture::new(4096)?;
    let supervisor = Supervisor::install()?;
    let running = supervisor.spawn(Launch {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), "echo hello >&2; exit 3".into()],
        env: Vec::new(),
        stdin: None,
        stdout: None,
        stderr: capture.writer()?,
        inherit: Vec::new(),
        core_dumps: CoreDumps::Suppress,
        limits: Limits { file_size: Some(1 << 20), address_space: None },
    })?;
    assert_eq!(running.wait(Duration::from_secs(60))?, Exit::Code(3));
    assert_eq!(capture.contents()?, b"hello\n");
    assert!(supervisor.reap_orphans()?.complete);
    Ok(())
}
```

`Supervisor` makes the process adopt the orphans of its descendants, and kills the children that it did not start itself. Do not start other processes from the same one. `Supervisor::within` starts the target in a `Sandbox`: a launcher puts it in user, PID, network, mount and IPC namespaces of its own, and denies it writes, the network and signals with Landlock. A layer that was asked for and does not work is an error, and the target is not started. `Auxiliary` is a process that starts targets that were fixed before, for one that then gives up its own rights with `sandbox::confine_engine`.

This is the only crate of the project where `unsafe` code is allowed. Its interface is safe, and [every unsafe piece is listed](https://github.com/santyxswc/splicefuzz/blob/main/docs/unsafe.md) with the reason why it is correct.
