// With lock_timeout = 0 the account key is kept in the Secret Service
// (KWallet, GNOME Keyring, KeePassXC), so the agent can unlock itself after
// it restarts, like the "never" vault timeout of the Bitwarden apps.
// shortcut: goes through libsecret's `secret-tool`, so Linux and BSD only;
// switch to a Secret Service or Keychain crate to support macOS.

pub const SECRET_TOOL: &str = "secret-tool";

// identifies the key of one account and profile
pub fn attributes(config: &crate::config::Config) -> Vec<String> {
    vec![
        "application".to_string(),
        "rbw".to_string(),
        "profile".to_string(),
        crate::dirs::profile(),
        "account".to_string(),
        format!(
            "{}:{}",
            config.server_name(),
            config.email.as_deref().unwrap_or_default()
        ),
    ]
}

pub fn label(config: &crate::config::Config) -> String {
    format!(
        "rbw account key ({})",
        config.email.as_deref().unwrap_or_default()
    )
}

// removes a remembered key; a missing secret-tool means nothing was stored
pub fn forget(config: &crate::config::Config) {
    let _ = std::process::Command::new(SECRET_TOOL)
        .arg("clear")
        .args(attributes(config))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}
