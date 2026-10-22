//! Config file location and persistence shared by desktop agents.

use std::fs;
use std::path::Path;

use uuid::Uuid;

use crate::protocol::AgentConfig;

pub fn get_config_path() -> String {
    #[cfg(target_os = "windows")]
    {
        r"C:\ProgramData\Guardian\config.json".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        "/etc/guardian-agent/config.json".to_string()
    }
}

fn prepare_config_parent(path: &str) -> Result<(), String> {
    let config_path = Path::new(path);
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if config_path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return Err(format!("refusing to use symlink config at {path}"));
    }
    Ok(())
}

pub fn load_or_create_config() -> AgentConfig {
    let config_path = get_config_path();
    println!("Loading config from: {config_path}");
    if let Err(error) = prepare_config_parent(&config_path) {
        eprintln!("Warning: {error}");
    }

    let mut config = fs::read_to_string(&config_path)
        .ok()
        .and_then(|data| serde_json::from_str::<AgentConfig>(&data).ok())
        .unwrap_or_default();

    if config
        .system_id
        .as_ref()
        .is_none_or(|value| value.trim().is_empty())
    {
        let new_uuid = Uuid::new_v4().to_string();
        println!("------------------------------------------------------------");
        println!("GENERATE NEW HOST UUID: {new_uuid}");
        println!("PLEASE REGISTER THIS HOST UUID IN THE SERVER WEB UI PANEL!");
        println!("------------------------------------------------------------");
        config.system_id = Some(new_uuid);
        save_config(&config);
    }

    config
}

pub fn save_config(config: &AgentConfig) {
    let config_path = get_config_path();
    if let Err(error) = prepare_config_parent(&config_path) {
        eprintln!("Warning: {error}");
        return;
    }
    match serde_json::to_string_pretty(config) {
        Ok(serialized) => {
            if let Err(error) = fs::write(&config_path, serialized) {
                eprintln!("Warning: Failed to save config to {config_path}: {error}");
                return;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(error) = fs::set_permissions(
                    &config_path,
                    fs::Permissions::from_mode(0o600),
                ) {
                    eprintln!("Warning: Failed to restrict permissions on {config_path}: {error}");
                }
            }
        }
        Err(error) => eprintln!("Warning: Failed to serialize config: {error}"),
    }
}

pub fn clear_agent_enrollment() -> Result<(), String> {
    let mut config = load_or_create_config();
    config.agent_token = None;
    let serialized = serde_json::to_string_pretty(&config)
        .map_err(|error| format!("Failed to serialize config: {error}"))?;
    let config_path = get_config_path();
    prepare_config_parent(&config_path)?;
    fs::write(&config_path, serialized)
        .map_err(|error| format!("Failed to write config: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("Failed to restrict config permissions: {error}"))?;
    }
    Ok(())
}

pub fn get_system_hostname() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        std::env::var("COMPUTERNAME")
            .ok()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(hostname) = std::env::var("HOSTNAME") {
            let trimmed = hostname.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Ok(hostname_file) = fs::read_to_string("/etc/hostname") {
            let trimmed = hostname_file.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        std::process::Command::new("hostname")
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map(|hostname| hostname.trim().to_string())
            .filter(|hostname| !hostname.is_empty())
    }
}

pub fn agent_version_string() -> String {
    let version = option_env!("GUARDIAN_AGENT_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    if version.starts_with('v') {
        version.to_string()
    } else {
        format!("v{version}")
    }
}
