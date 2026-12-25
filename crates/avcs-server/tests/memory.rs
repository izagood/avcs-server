//! How much memory the program takes. In a process of its own, to see only that.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

use avcs_core::identity::{PublicKey, generate_keypair};
use avcs_server::limits::FETCH_BODY_BYTES;
use avcs_server::repos::Repos;
use tempfile::TempDir;

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        _ = self.0.kill();
        _ = self.0.wait();
    }
}

/// The most memory a process has had, in KiB. Where the system does not tell, what it has now.
fn memory(pid: u32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let peak = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let now = || {
        let ps = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output();
        String::from_utf8(ps.unwrap().stdout).unwrap()
    };
    let text = peak.map(str::to_owned).unwrap_or_else(now);
    text.trim().trim_end_matches(" kB").parse().unwrap()
}

#[test]
fn a_fetch_takes_little_more_memory_than_its_body() {
    let dir = TempDir::new().unwrap();
    let (keys, data) = (dir.path().join("root.pem"), dir.path().join("data"));
    let root = generate_keypair().unwrap().public_key;
    fs::write(&keys, &root).unwrap();
    let repos = Repos::open(&data, &[PublicKey::from_pem(&root).unwrap()]).unwrap();
    repos.find_or_create("acme/web").unwrap();
    drop(repos);
    let mut server = Command::new(env!("CARGO_BIN_EXE_avcs-server"))
        .env("AVCS_SERVER_ROOT_KEYS", &keys)
        .env("AVCS_SERVER_DATA", &data)
        .env("PORT", "0")
        .stdout(Stdio::piped())
        .spawn()
        .map(Running)
        .unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(server.0.stdout.take().unwrap());
    out.read_line(&mut line).unwrap();
    let address = line.split_once("http://").unwrap().1;
    let address = address.split_whitespace().next().unwrap();

    let before = memory(server.0.id());
    let list = vec![r#"{"":0}"#; FETCH_BODY_BYTES / 8].join(",");
    let body = format!(r#"{{"oids":[{list}]}}"#);
    let mut s = TcpStream::connect(address).unwrap();
    let length = body.len();
    let head = format!(
        "POST /acme/web/objects/fetch HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: {length}\r\n\r\n"
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body.as_bytes()).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    assert!(reply.contains("fetchOids"), "{reply}");
    let more = memory(server.0.id()).saturating_sub(before);
    assert!(more < 32 * 1024, "{more} KiB");
}
