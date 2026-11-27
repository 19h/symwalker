use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::Value;

const BUILD_ID: &str = "01234567";

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_symwalker"));
    command.env("NO_PROXY", "127.0.0.1");
    command
}

fn elf(id: [u8; 4], big_endian: bool) -> Vec<u8> {
    let mut bytes = vec![0; 140];
    bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1 + u8::from(big_endian), 1]);

    let mut put = |offset: usize, width: usize, value: u64| {
        if big_endian {
            bytes[offset..offset + width].copy_from_slice(&value.to_be_bytes()[8 - width..]);
        } else {
            bytes[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
        }
    };

    put(16, 2, 2); // ET_EXEC
    put(18, 2, 62); // EM_X86_64
    put(20, 4, 1); // EV_CURRENT
    put(32, 8, 64); // e_phoff
    put(52, 2, 64); // e_ehsize
    put(54, 2, 56); // e_phentsize
    put(56, 2, 1); // e_phnum
    put(64, 4, 4); // PT_NOTE
    put(72, 8, 120); // p_offset
    put(96, 8, 20); // p_filesz
    put(104, 8, 20); // p_memsz
    put(112, 8, 4); // p_align
    put(120, 4, 4); // n_namesz
    put(124, 4, 4); // n_descsz
    put(128, 4, 3); // NT_GNU_BUILD_ID

    bytes[132..136].copy_from_slice(b"GNU\0");
    bytes[136..140].copy_from_slice(&id);
    bytes
}

fn valid_elf() -> Vec<u8> {
    elf([0x01, 0x23, 0x45, 0x67], false)
}

fn records(bytes: &[u8]) -> Vec<Value> {
    serde_json::from_slice(bytes).unwrap()
}

#[test]
fn probes_extensionless_and_explicit_files_and_keeps_json_clean() {
    let root = tempfile::tempdir().unwrap();
    let explicit = root.path().join("explicit");
    let tree = root.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(&explicit, elf([0x01, 0x23, 0x45, 0x67], true)).unwrap();
    fs::write(tree.join("plain"), "irrelevant").unwrap();
    fs::write(tree.join("included.BIN"), valid_elf()).unwrap();
    fs::write(tree.join("excluded.elf"), valid_elf()).unwrap();

    let output = command()
        .args(["--json", "--show-stripped", "-e", ".bin"])
        .arg(&tree)
        .arg(&explicit)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let records = records(&output.stdout);
    assert_eq!(records.len(), 2);
    assert!(records.iter().all(|record| record["build_id"] == BUILD_ID));
    let progress = String::from_utf8(output.stderr).unwrap();
    assert!(progress.contains("scanning"));
    assert!(progress.contains("inspected 2/2"));

    let output = command()
        .args(["--jsonl", "--quiet", "--show-stripped"])
        .arg(&tree)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert!(output.stderr.is_empty());
    let lines: Vec<Value> = output
        .stdout
        .lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
}

#[test]
fn nested_output_is_pruned_and_tree_layout_preserves_duplicate_basenames() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("collection");
    fs::create_dir(&output).unwrap();
    fs::write(output.join("already-there"), valid_elf()).unwrap();
    for name in ["first", "second"] {
        let path = root.path().join(name);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("kernel"), valid_elf()).unwrap();
    }

    let result = command()
        .args(["--json", "-b", "--preserve-tree", "-o"])
        .arg(&output)
        .arg(root.path())
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert_eq!(records(&result.stdout).len(), 2);
    assert_eq!(
        fs::read(output.join("tree/first/kernel")).unwrap(),
        valid_elf()
    );
    assert_eq!(
        fs::read(output.join("tree/second/kernel")).unwrap(),
        valid_elf()
    );
    let manifest: Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["count"], 2);
}

#[test]
fn flat_output_reports_collisions_and_keeps_processing() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("out");
    let inputs = ["first", "second"].map(|name| {
        let directory = root.path().join(name);
        fs::create_dir(&directory).unwrap();
        let file = directory.join("kernel");
        fs::write(&file, valid_elf()).unwrap();
        file
    });

    let result = command()
        .args(["--json", "-b", "--force", "-o"])
        .arg(&output)
        .args(inputs)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(fs::read(output.join("kernel")).unwrap(), valid_elf());
    let records = records(&result.stdout);
    assert_eq!(records.len(), 2);
    assert!(records
        .iter()
        .any(|entry| entry["output"]["binary_status"]["status"] == "name_conflict"));
    assert!(String::from_utf8_lossy(&result.stderr).contains("multiple different sources"));
}

#[test]
fn reports_progress_during_a_slow_request_and_downloads_each_build_once() {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("inputs");
    let output = root.path().join("output");
    fs::create_dir(&input).unwrap();
    for index in 0..20 {
        fs::write(input.join(index.to_string()), valid_elf()).unwrap();
    }

    let server = TestServer::new(valid_elf(), Duration::from_millis(1600));
    let mut child = command()
        .args([
            "--json",
            "--download-remote",
            "--check-remote",
            "-j",
            "4",
            "--debuginfod-urls",
        ])
        .arg(&server.url)
        .arg("-o")
        .arg(&output)
        .arg(&input)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = child.stderr.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let first = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    let second = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(first.contains("scanning"), "{first}");
    assert!(
        second.contains("progress") && second.contains("debuginfod download"),
        "{second}"
    );

    let result = child.wait_with_output().unwrap();
    reader.join().unwrap();
    assert!(result.status.success(), "{:?}", result);
    let records = records(&result.stdout);
    assert_eq!(records.len(), 20);
    assert!(records
        .iter()
        .all(|record| record["debuginfod_available"] == true));
    assert_eq!(
        server.requests.lock().unwrap().as_slice(),
        ["GET /symbols/buildid/01234567/debuginfo"]
    );
    assert_eq!(
        fs::read(output.join("01234567.debug")).unwrap(),
        valid_elf()
    );
}

#[test]
fn rejects_wrong_builds_and_preserves_an_existing_destination() {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("kernel");
    fs::write(&input, valid_elf()).unwrap();
    let dest = root.path().join("kernel.debug");
    fs::write(&dest, b"old contents").unwrap();
    let server = TestServer::new(elf([4, 3, 2, 1], false), Duration::ZERO);

    let result = command()
        .args(["--json", "--download", "--force", "--debuginfod-urls"])
        .arg(&server.url)
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(records(&result.stdout)[0]["download"]["status"], "failed");
    assert_eq!(fs::read(&dest).unwrap(), b"old contents");
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
}

#[test]
fn nonexistent_paths_do_not_discard_valid_results() {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("kernel");
    fs::write(&input, valid_elf()).unwrap();
    let result = command()
        .args(["--json", "--show-stripped"])
        .arg(root.path().join("missing"))
        .arg(input)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(records(&result.stdout).len(), 1);
    assert!(String::from_utf8_lossy(&result.stderr).contains("missing"));
}

#[test]
fn search_retries_transient_errors_and_treats_missing_symbols_as_a_result() {
    let root = tempfile::tempdir().unwrap();
    let present = root.path().join("present");
    let missing = root.path().join("missing");
    fs::write(&present, valid_elf()).unwrap();
    fs::write(&missing, elf([0xde, 0xad, 0xbe, 0xef], false)).unwrap();

    let server = TestServer::with_responses(valid_elf(), Duration::ZERO, |path, count| {
        if path.ends_with("/deadbeef/debuginfo") {
            "404 Not Found"
        } else if count == 1 {
            "503 Service Unavailable"
        } else {
            "200 OK"
        }
    });
    let result = command()
        .args(["--json", "--search", "--debuginfod-urls"])
        .arg(&server.url)
        .args([&present, &missing])
        .output()
        .unwrap();

    assert!(result.status.success(), "{:?}", result);
    let records = records(&result.stdout);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["build_id"], BUILD_ID);
    assert_eq!(records[0]["debuginfod_available"], true);

    let mut requests = server.requests.lock().unwrap().clone();
    requests.sort_unstable();
    assert_eq!(
        requests,
        [
            "HEAD /symbols/buildid/01234567/debuginfo",
            "HEAD /symbols/buildid/01234567/debuginfo",
            "HEAD /symbols/buildid/deadbeef/debuginfo",
        ]
    );
}

#[test]
fn skips_java_class_files_with_fat_mach_o_magic() {
    let root = tempfile::tempdir().unwrap();
    let class = root.path().join("Long.class");

    let mut bytes = vec![0; 4096];
    bytes[..11].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61, 0, 2, 1]);
    fs::write(&class, bytes).unwrap();

    let result = command()
        .args(["--json", "--show-stripped"])
        .arg(class)
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert!(records(&result.stdout).is_empty());
}

struct TestServer {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl TestServer {
    fn new(body: Vec<u8>, delay: Duration) -> Self {
        Self::with_responses(body, delay, |_, _| "200 OK")
    }

    fn with_responses(
        body: Vec<u8>,
        delay: Duration,
        status: fn(&str, usize) -> &'static str,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/symbols/", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let request_log = requests.clone();
        let should_stop = stop.clone();
        let thread = thread::spawn(move || {
            while !should_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = respond(&mut stream, &request_log, &body, delay, status);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("test server accept: {error}"),
                }
            }
        });

        Self {
            url,
            requests,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}

fn respond(
    stream: &mut TcpStream,
    requests: &Mutex<Vec<String>>,
    body: &[u8],
    delay: Duration,
    status: fn(&str, usize) -> &'static str,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;

    let mut reader = BufReader::new(&mut *stream);
    let mut request = String::new();
    reader.read_line(&mut request)?;
    let mut header = String::new();
    while reader.read_line(&mut header)? != 0 && header != "\r\n" {
        header.clear();
    }

    let mut parts = request.split_whitespace();
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        return Ok(());
    };
    let request = format!("{method} {path}");
    let status = {
        let mut requests = requests.lock().unwrap();
        let prior_attempts = requests.iter().filter(|value| **value == request).count();
        requests.push(request);
        status(path, prior_attempts + 1)
    };

    thread::sleep(delay);
    let sends_body = status == "200 OK" && method == "GET";
    let length = if sends_body { body.len() } else { 0 };
    let response =
        format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
    stream.write_all(response.as_bytes())?;
    if sends_body {
        stream.write_all(body)?;
    }
    Ok(())
}
