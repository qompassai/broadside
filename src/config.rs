//! Server configuration: where the site tree lives, where
//! broadside keeps its state (receipt log, source registry), and
//! the deploy coordinates. Precedence: CLI flags > BROADSIDE_*
//! environment > the XDG config file
//! ($XDG_CONFIG_HOME/broadside/broadside.toml, else
//! ~/.config/broadside/broadside.toml) > compiled-in defaults.
//! Defaults are the estate's real coordinates, named in one
//! place so a staging run overrides them explicitly — never
//! silently. The ssh_key value is a PATH only; key material
//! never enters the config file.

use std::path::PathBuf;

/// The production deploy target (OCI host, Caddy root for
/// qompass.ai) and its access-log path. Deploy refuses to treat
/// any other target as production.
pub const PROD_TARGET: &str = "ubuntu@137.131.28.242:/var/www/qompass.ai/";
pub const PROD_HOST: &str = "137.131.28.242";
pub const HOST_ACCESS_LOG: &str = "/var/log/caddy/qompass.ai.log";

#[derive(Clone, Debug)]
pub struct Config {
    /// The qompass.ai site package tree (cargo-leptos).
    pub site_root: PathBuf,
    /// broadside's own state: receipts.jsonl + sources.json.
    pub state_dir: PathBuf,
    /// Public base URL of the site.
    pub base_url: String,
    /// Deploy target: the production coordinates, or a local
    /// staging directory (deploy treats local paths as staging).
    pub deploy_target: String,
    /// SSH key for the deploy host (read-back + rsync + canary log).
    pub ssh_key: PathBuf,
    /// Pinned canary-manifest signer: base64url Ed25519 public key.
    /// None = no signer pinned = honeypot injection fails closed.
    pub canary_signer_pubkey: Option<String>,
}

impl Config {
    pub fn receipts(&self) -> crate::receipts::ReceiptLog {
        crate::receipts::ReceiptLog::new(self.state_dir.join("receipts.jsonl"))
    }

    pub fn sources_path(&self) -> PathBuf {
        self.state_dir.join("sources.json")
    }

    pub fn dist(&self) -> PathBuf {
        self.site_root.join("dist")
    }

    /// Production means the exact estate coordinates over SSH.
    pub fn target_is_production(&self) -> bool {
        self.deploy_target == PROD_TARGET
    }

    /// A staging target is a local directory path (no SSH syntax).
    pub fn target_is_local(&self) -> bool {
        !self.deploy_target.contains('@') && !self.deploy_target.contains(':')
    }
}

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// The XDG config file's recognised keys. Unknown keys are
/// refused (a typo must not silently drop a setting).
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    site_root: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    base_url: Option<String>,
    deploy_target: Option<String>,
    ssh_key: Option<PathBuf>,
    canary_signer_pubkey: Option<String>,
}

/// Where the config file lives:
/// `$XDG_CONFIG_HOME/broadside/broadside.toml`, else
/// `~/.config/broadside/broadside.toml`.
fn config_path() -> Option<PathBuf> {
    let base = match std::env::var("XDG_CONFIG_HOME") {
        Ok(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => home().join(".config"),
    };
    Some(base.join("broadside").join("broadside.toml"))
}

/// Load the config file when one exists. A missing file is not
/// an error; a malformed file is.
fn load_file_config() -> Result<FileConfig, String> {
    let Some(path) = config_path() else {
        return Ok(FileConfig::default());
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileConfig::default());
        }
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    toml::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))
}

/// Compiled defaults, overlaid by the config file, then by
/// BROADSIDE_* environment variables; the CLI parser in main.rs
/// overlays flags on top of this.
pub fn from_env() -> Config {
    match try_from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("broadside: config: {e}");
            std::process::exit(2);
        }
    }
}

pub fn try_from_env() -> Result<Config, String> {
    let file = load_file_config()?;
    let env_path = |name: &str| std::env::var_os(name).map(PathBuf::from);
    Ok(Config {
        site_root: env_path("BROADSIDE_SITE_ROOT")
            .or(file.site_root)
            .unwrap_or_else(|| home().join("qompass-site-package-wt")),
        state_dir: env_path("BROADSIDE_STATE_DIR")
            .or(file.state_dir)
            .unwrap_or_else(|| home().join(".local").join("share").join("broadside")),
        base_url: std::env::var("BROADSIDE_BASE_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .or(file.base_url)
            .unwrap_or_else(|| "https://qompass.ai".to_string()),
        deploy_target: std::env::var("BROADSIDE_DEPLOY_TARGET")
            .ok()
            .filter(|v| !v.is_empty())
            .or(file.deploy_target)
            .unwrap_or_else(|| PROD_TARGET.to_string()),
        ssh_key: env_path("BROADSIDE_SSH_KEY")
            .or(file.ssh_key)
            .unwrap_or_else(|| home().join(".ssh").join("oci_qompass_ed25519")),
        canary_signer_pubkey: std::env::var("BROADSIDE_CANARY_SIGNER_PUBKEY")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or(file.canary_signer_pubkey),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_target_recognition() {
        let mut cfg = from_env();
        cfg.deploy_target = PROD_TARGET.to_string();
        assert!(cfg.target_is_production());
        assert!(!cfg.target_is_local());
        cfg.deploy_target = "/tmp/staging-site".to_string();
        assert!(!cfg.target_is_production());
        assert!(cfg.target_is_local());
        // Adversarial: a lookalike SSH target is not production.
        cfg.deploy_target = "ubuntu@137.131.28.242:/var/www/evil/".to_string();
        assert!(!cfg.target_is_production());
        assert!(!cfg.target_is_local());
    }

    #[test]
    fn file_config_parses_and_refuses_unknown_keys() {
        let cfg: FileConfig = toml::from_str(
            "site_root = \"/tmp/site\"\nbase_url = \"https://example.invalid\"\n",
        )
        .expect("parse");
        assert_eq!(cfg.site_root, Some(PathBuf::from("/tmp/site")));
        assert_eq!(cfg.base_url.as_deref(), Some("https://example.invalid"));
        assert!(toml::from_str::<FileConfig>("bogus = 1\n").is_err());
    }
}
