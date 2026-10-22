use super::*;

#[cfg(unix)]
#[test]
fn login_token_file_refuses_group_or_other_readable_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!("login-token-file-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let credential_path = root.join("credential.json");
    let token_path = root.join("device-token");
    fs::write(&token_path, "device-bearer-token\n").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o640)).unwrap();

    let login_args = || {
        vec![
            credential_path.as_os_str().to_owned(),
            OsString::from("--token-file"),
            token_path.as_os_str().to_owned(),
            OsString::from("--account-key-id"),
            OsString::from("account-key"),
            OsString::from("--account-key-pubkey"),
            OsString::from("01".repeat(32)),
        ]
    };
    let error = cmd_login(&login_args()).unwrap_err();
    assert!(
        error.message.contains("readable by other users"),
        "unexpected login error: {}",
        error.message
    );
    assert!(
        !credential_path.exists(),
        "refused credentials must not be written"
    );

    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    cmd_login(&login_args()).unwrap();
    let saved: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert_eq!(saved["device_token"], "device-bearer-token");

    fs::remove_dir_all(&root).unwrap();
}
