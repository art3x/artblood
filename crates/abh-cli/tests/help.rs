use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command as ProcessCommand, Stdio},
};

#[test]
fn help_mentions_core_commands() {
    let mut cmd = Command::cargo_bin("abh").unwrap();
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("ingest"))
        .stdout(predicate::str::contains("stats"))
        .stdout(predicate::str::contains("query"))
        .stdout(predicate::str::contains("cert-esc"))
        .stdout(predicate::str::contains("export"))
        .stdout(predicate::str::contains("diff"))
        .stdout(predicate::str::contains("report"))
        .stdout(predicate::str::contains("blood"))
        .stdout(predicate::str::contains("mcp"))
        .stdout(predicate::str::contains("ui"));
}

#[test]
fn ingest_help_mentions_directory_inputs() {
    let mut cmd = Command::cargo_bin("abh").unwrap();
    cmd.args(["ingest", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "JSON files, directories, or ZIP archives",
        ))
        .stdout(predicate::str::contains(
            "Import JSON files from a directory",
        ));
}

#[test]
fn documented_analysis_commands_expose_output_options() {
    for command in ["owned-to-tier0", "dangerous-acls", "cert-esc"] {
        let mut cmd = Command::cargo_bin("abh").unwrap();
        cmd.args([command, "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("--output"));
    }
}

#[test]
fn mcp_help_describes_fixed_cache_and_stdio() {
    let mut cmd = Command::cargo_bin("abh").unwrap();
    cmd.args(["mcp", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("MCP stdio"))
        .stdout(predicate::str::contains("--cache"))
        .stdout(predicate::str::contains("Fixed cache path"));
}

#[test]
fn mcp_stdio_initializes_and_lists_tools_without_stdout_noise() {
    let temporary = tempfile::tempdir().unwrap();
    let cache = temporary.path().join("not-created-yet");
    let input = temporary.path().join("input");
    std::fs::create_dir(&input).unwrap();
    std::fs::write(
        input.join("users.json"),
        serde_json::to_vec(&serde_json::json!({
            "nodes": [{
                "id": "user-1",
                "kind": "User",
                "name": "ALICE@CORP.LOCAL"
            }],
            "edges": []
        }))
        .unwrap(),
    )
    .unwrap();
    let mut child = ProcessCommand::new(assert_cmd::cargo::cargo_bin!("abh"))
        .args(["mcp", "--cache"])
        .arg(&cache)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut stdout = BufReader::new(stdout);

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "abh-test", "version": "1"}
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let initialized: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(initialized["id"], 1);
    assert_eq!(initialized["result"]["serverInfo"]["name"], "artblood");
    assert!(initialized["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("authoritative local source"));

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let listed: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(listed["id"], 2);
    let names = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 8);
    assert!(names.contains(&"graph_stats"));
    assert!(names.contains(&"ingest"));

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ingest",
                "arguments": {
                    "inputs": [input.display().to_string()],
                    "mode": "create"
                }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let ingested: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(ingested["id"], 3);
    assert_ne!(ingested["result"]["isError"], true);
    assert_eq!(
        ingested["result"]["structuredContent"]["graph"]["node_count"],
        1
    );

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "graph_stats", "arguments": {}}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    stdout.read_line(&mut line).unwrap();
    let stats: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(stats["id"], 4);
    assert_eq!(stats["result"]["structuredContent"]["node_count"], 1);

    child.kill().unwrap();
    child.wait().unwrap();
}
