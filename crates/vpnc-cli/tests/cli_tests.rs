use assert_cmd::Command;
use serde_json::Value;

#[test]
fn cli_end_to_end_json_and_i18n() {
    let tmp = tempfile::tempdir().unwrap();
    let vpnc_home = tmp.path();

    let secret_uuid = "550e8400-e29b-41d4-a716-446655440077";
    let link = format!(
        "vless://{secret_uuid}@cli.example.com:443?security=tls&sni=cli.example.com#CLI%20Node"
    );

    // 1. Import via --text --json
    let out = Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["--json", "import", "--text", &link])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&out).unwrap();
    let profile_id = report["items"][0]["profile_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. List --json
    let out = Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["--json", "list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let list: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["id"], profile_id);

    // 3. Show masks secret by default
    let out = Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["--json", "show", &profile_id])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let shown: Value = serde_json::from_slice(&out).unwrap();
    assert_ne!(shown["user_id"].as_str().unwrap(), secret_uuid);

    // 4. Show --reveal prints actual secret
    let out = Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["--json", "show", &profile_id, "--reveal"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let revealed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(revealed["user_id"].as_str().unwrap(), secret_uuid);

    // 5. Edit --set name=... --json
    let out = Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["--json", "edit", &profile_id, "--set", "name=Renamed Node"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let edited: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(edited["name"], "Renamed Node");

    // 6. Link --json
    let out = Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["--json", "link", &profile_id])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let linked: Value = serde_json::from_slice(&out).unwrap();
    assert!(linked["link"].as_str().unwrap().starts_with("vless://"));

    // 7. Delete --json
    let out = Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["--json", "delete", &profile_id])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let deleted: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(deleted["deleted"], profile_id);

    // 8. List with --lang fr prints French text
    let out = Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["--lang", "fr", "list"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let fr_text = String::from_utf8(out).unwrap();
    assert!(
        fr_text.contains("Aucun profil enregistré"),
        "got: {fr_text}"
    );

    // 9. Speed without --yes on non-TTY exits with code 2
    Command::cargo_bin("vpnconnect")
        .unwrap()
        .env("VPNC_HOME", vpnc_home)
        .args(["speed"])
        .assert()
        .code(2);
}
