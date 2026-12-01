//! `--metrics-port` moves `/metrics` off the API port (postguard-ops#71).
//!
//! A deployment sets it so its cluster can scrape `/metrics` while its ingress
//! forwards only the API port; the PKG's public host then has no `/metrics` to
//! reach. What that rests on is how `exec` wires its two servers, which no
//! in-process `App` test sees, so these run the built binary on real ports:
//! the API port must stop answering `/metrics`, the metrics port must answer
//! nothing else, and the counters the API records must show on the metrics
//! port, which only holds while both servers share the process registry.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_pg-pkg");

/// A fresh directory with a generated key pair, removed on drop.
struct Keys(PathBuf);

impl Keys {
    fn generate(name: &str) -> Keys {
        let dir =
            std::env::temp_dir().join(format!("pg-pkg-metrics-port-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let status = Command::new(BIN)
            .arg("gen")
            .args(key_args(&dir))
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "pg-pkg gen failed");
        Keys(dir)
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn key_args(dir: &Path) -> Vec<String> {
    [
        ("--ibe-secret-path", "pkg_ibe.sec"),
        ("--ibe-public-path", "pkg_ibe.pub"),
        ("--ibs-secret-path", "pkg_ibs.sec"),
        ("--ibs-public-path", "pkg_ibs.pub"),
    ]
    .iter()
    .flat_map(|(flag, file)| [flag.to_string(), dir.join(file).display().to_string()])
    .collect()
}

/// A port nothing listens on right now.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A running `pg-pkg server`, killed on drop.
struct Server(Child);

impl Server {
    fn start(keys: &Keys, port: u16, metrics_port: Option<u16>, env: &[(&str, &str)]) -> Server {
        let mut cmd = Command::new(BIN);
        cmd.args(["server", "-H", "127.0.0.1", "-p", &port.to_string()])
            .args(["--allowed-origins", "*"])
            .args(key_args(&keys.0))
            // Whatever the caller's environment holds must not decide the test.
            .env_remove("PKG_METRICS_TOKEN")
            .env_remove("PKG_METRICS_PORT")
            .env_remove("DATABASE_URL")
            .envs(env.iter().copied())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(metrics_port) = metrics_port {
            cmd.args(["--metrics-port", &metrics_port.to_string()]);
        }
        let server = Server(cmd.spawn().unwrap());
        server.wait_for(port);
        if let Some(metrics_port) = metrics_port {
            server.wait_for(metrics_port);
        }
        server
    }

    fn wait_for(&self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(Instant::now() < deadline, "nothing listens on {port}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `GET path` on `port`: the status code and the body.
fn get(port: u16, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {response:?}"));
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}

#[test]
fn metrics_port_takes_metrics_off_the_api_port() {
    let keys = Keys::generate("split");
    let (api, metrics) = (free_port(), free_port());
    let _server = Server::start(&keys, api, Some(metrics), &[]);

    assert_eq!(get(api, "/v2/parameters").0, 200);
    assert_eq!(get(api, "/health").0, 200);
    assert_eq!(
        get(api, "/metrics").0,
        404,
        "the API port, which the ingress forwards, must not serve /metrics"
    );

    let (status, body) = get(metrics, "/metrics");
    assert_eq!(status, 200);
    assert!(
        body.contains("postguard_clients{"),
        "the metrics port must expose what the API port counted, got:\n{body}"
    );

    for path in ["/v2/parameters", "/health"] {
        assert_eq!(
            get(metrics, path).0,
            404,
            "the metrics port serves /metrics and nothing else, but answered {path}"
        );
    }
}

#[test]
fn without_a_metrics_port_metrics_stays_on_the_api_port() {
    let keys = Keys::generate("joined");
    let api = free_port();
    let _server = Server::start(&keys, api, None, &[]);

    assert_eq!(get(api, "/metrics").0, 200);
}

/// A deployment that threads an optional variable through sets it empty when
/// unset; that must start the PKG as if it were absent, not refuse to start.
#[test]
fn an_empty_metrics_port_is_no_metrics_port() {
    let keys = Keys::generate("empty");
    let api = free_port();
    let _server = Server::start(&keys, api, None, &[("PKG_METRICS_PORT", "")]);

    assert_eq!(get(api, "/metrics").0, 200);
}

#[test]
fn the_metrics_port_cannot_be_the_api_port() {
    let keys = Keys::generate("same");
    let port = free_port();
    let output = Command::new(BIN)
        .args(["server", "-H", "127.0.0.1", "-p", &port.to_string()])
        .args(["--metrics-port", &port.to_string()])
        .args(["--allowed-origins", "*"])
        .args(key_args(&keys.0))
        .env_remove("PKG_METRICS_TOKEN")
        .env_remove("PKG_METRICS_PORT")
        .env_remove("DATABASE_URL")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--metrics-port"),
        "the error must name the option, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
