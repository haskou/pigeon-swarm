// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-idle`: e2e-only stand-in for the node binary while `pigeon-node`
//! is still the empty placeholder (it exits at once, so containers would not
//! stay up). Never part of the shipped image; see `e2e/README.md`.
//!
//! Modes:
//! * no argument: echo server on `0.0.0.0:4001` (keeps the container alive and
//!   gives the packet capture something to see);
//! * `--healthy`: exit 0 if the local echo server accepts a connection;
//! * `--probe`: print `key=value` facts about the sandbox (uid, which paths
//!   are writable, whether a shell exists);
//! * `--ping HOST:PORT TOKEN`: send TOKEN to another container and check the echo.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::exit;
use std::thread;
use std::time::Duration;

const PORT: u16 = 4001;

fn write_probe(path: &str) -> String {
    match std::fs::File::create(path) {
        Ok(_) => {
            let _ = std::fs::remove_file(path);
            "ok".to_string()
        }
        Err(e) => match e.raw_os_error() {
            Some(30) => "EROFS".to_string(),
            Some(13) => "EACCES".to_string(),
            _ => format!("err:{e}"),
        },
    }
}

fn uid() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
        })
        .unwrap_or_else(|| "unknown".to_string())
}

fn probe() {
    println!("uid={}", uid());
    println!("rootfs_write={}", write_probe("/pigeon-probe"));
    println!("etc_write={}", write_probe("/etc/pigeon-probe"));
    println!("tmp_write={}", write_probe("/tmp/pigeon-probe"));
    println!("data_write={}", write_probe("/data/pigeon-probe"));
    let shell = ["/bin/sh", "/bin/bash", "/busybox/sh", "/usr/bin/sh"]
        .iter()
        .any(|p| std::path::Path::new(p).exists());
    println!("shell={}", if shell { "present" } else { "absent" });
}

fn ping(addr: &str, token: &str) -> i32 {
    let Ok(mut s) = TcpStream::connect(addr) else {
        eprintln!("connect {addr} failed");
        return 1;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    if s.write_all(token.as_bytes()).is_err() {
        return 1;
    }
    let mut buf = vec![0u8; token.len()];
    if s.read_exact(&mut buf).is_err() || buf != token.as_bytes() {
        eprintln!("bad echo from {addr}");
        return 1;
    }
    println!("echo={token}");
    0
}

fn serve() -> ! {
    let listener = match TcpListener::bind(("0.0.0.0", PORT)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind :{PORT}: {e}");
            exit(1);
        }
    };
    for conn in listener.incoming().flatten() {
        thread::spawn(move || {
            let mut conn = conn;
            let mut buf = [0u8; 1024];
            while let Ok(n) = conn.read(&mut buf) {
                if n == 0 || conn.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
    }
    exit(0);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => serve(),
        Some("--healthy") => exit(ping(&format!("127.0.0.1:{PORT}"), "h")),
        Some("--probe") => probe(),
        Some("--ping") if args.len() == 3 => exit(ping(&args[1], &args[2])),
        Some(_) => {
            eprintln!("usage: pigeon-idle [--healthy | --probe | --ping HOST:PORT TOKEN]");
            exit(2);
        }
    }
}
