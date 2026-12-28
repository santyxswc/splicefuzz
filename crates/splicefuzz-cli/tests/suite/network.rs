/*
 * @file network.rs
 * @brief A report is symbolized without asking a server.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief A report is symbolized without asking a server.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::TcpListener;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use crate::support::{has_symbolizer, input, repro, stdout};

/// @brief Counts the requests that reach a server of debug information while a
/// command runs.
///
/// @param prepare Tells the command where the server is.
///
/// @return How many connections there were.
fn connections(prepare: impl FnOnce(&mut Command, &str)) -> usize {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let (stop, stopped) = mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        let mut count = 0;
        loop {
            match listener.accept() {
                Ok((mut connection, _)) => {
                    count += 1;
                    // Enough of the request to answer that there is nothing.
                    connection.set_nonblocking(false).unwrap();
                    let _ = connection.read(&mut [0; 4096]);
                    let _ = connection.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    // After the command has ended, one more look is enough: a
                    // connection it made is already in the queue.
                    if stopped.try_recv().is_ok() {
                        return count;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        }
    });

    let mut command = repro();
    prepare(&mut command, &url);
    let output = command
        .arg("--")
        .arg(splicefuzz_e2e::program("heap-overflow"))
        .output()
        .unwrap();
    let text = stdout(&output, 1);
    assert_eq!(text.contains("\n  #0   main /"), has_symbolizer(), "{text}");
    stop.send(()).unwrap();
    server.join().unwrap()
}

#[test]
fn the_symbolizer_does_not_query_the_server_of_the_user() {
    let home = std::env::temp_dir();
    let count = connections(|command, url| {
        command
            .env("DEBUGINFOD_URLS", url)
            .env("HOME", &home)
            .arg(input("network", b""));
    });
    assert_eq!(count, 0);
}

#[test]
fn the_same_symbolizer_would_query_a_server_it_was_told_about() {
    // Without this, the test above would also pass with a symbolizer that
    // cannot use the network at all.
    if !has_symbolizer() {
        return;
    }
    let home = std::env::temp_dir();
    let count = connections(|command, url| {
        command
            // In a sandbox it has no network.
            .args(["--sandbox", "off"])
            .arg("--env")
            .arg(format!("DEBUGINFOD_URLS={url}"))
            .arg("--env")
            .arg(format!("HOME={}", home.display()))
            .arg(input("network-control", b""));
    });
    assert!(count > 0);
}
