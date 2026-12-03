//! `samerootd --version`, and the version that the node reports in `status`.

mod common;

use common::*;
use sameroot_rpc::{Fields, request};

#[test]
fn the_node_prints_its_version_and_reports_it_in_status() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_samerootd"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("samerootd {}", sameroot_rpc::build_version())
    );

    let mut node = Daemon::new();
    node.start();
    assert_eq!(
        node.call(request("status")).text("version"),
        Some(sameroot_rpc::build_version().as_str())
    );
}
