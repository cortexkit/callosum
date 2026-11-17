use super::*;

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
            OsString::from("--token-file"),
            token_path.as_os_str().to_owned(),
            OsString::from("--account-key-id"),
            OsString::from("account-key"),
            OsString::from("--account-key-pubkey"),
            OsString::from("01".repeat(32)),
        ]
    };
    let error = match super::secret_ops::login_params(&login_args()) {
        Err(error) => error,
        Ok(_) => panic!("readable-by-others token file was accepted"),
    };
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
    let request = super::secret_ops::login_params(&login_args()).unwrap();
    assert_eq!(request.device_token, "device-bearer-token");
    assert!(
        !credential_path.exists(),
        "the CLI never writes the daemon's credential backend"
    );

    fs::remove_dir_all(&root).unwrap();
}
