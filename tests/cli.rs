use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn help_lists_every_flag() {
    Command::cargo_bin("certinfo")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("--json"))
        .stdout(predicate::str::contains("--chain"))
        .stdout(predicate::str::contains("--threshold"))
        .stdout(predicate::str::contains("--timeout"))
        .stdout(predicate::str::contains("--no-color"));
}

#[test]
fn missing_host_argument_is_user_error() {
    Command::cargo_bin("certinfo")
        .unwrap()
        .assert()
        .failure()
        .stderr(predicate::str::contains("required"));
}

#[test]
fn bad_port_fails_with_exit_code_two() {
    Command::cargo_bin("certinfo")
        .unwrap()
        .arg("example.com:not-a-port")
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("invalid port"));
}

#[test]
fn unreachable_host_fails_with_exit_code_two() {
    // .invalid is reserved by RFC 2606 for exactly this purpose.
    Command::cargo_bin("certinfo")
        .unwrap()
        .args(["--timeout", "3", "nx-host.invalid"])
        .assert()
        .failure()
        .code(2)
        .stderr(predicate::str::contains("connect"));
}
