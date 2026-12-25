use crate::error::BaoError;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MASK_VALUE: &str = "********";

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum AddrSpec {
    One(String),
    Many(Vec<String>),
}

impl AddrSpec {
    fn into_vec(self) -> Vec<String> {
        match self {
            AddrSpec::One(s) => vec![s],
            AddrSpec::Many(v) => v,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawPathEntry {
    Simple(String),
    Detailed(RawPathObject),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPathObject {
    pub path: String,
    pub version: Option<u64>,
    #[serde(default)]
    pub optional: bool,
    pub kv_version: Option<u8>,
    pub only: Option<Vec<String>>,
    pub prefix: Option<String>,
    #[serde(default)]
    pub remap: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSecretFileSpec {
    pub path: String,
    pub key: String,
    pub target: String,
    pub mode: Option<String>,
    #[serde(default)]
    pub base64: bool,
    pub kv_version: Option<u8>,
    pub version: Option<u64>,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawOpenBaoSpec {
    pub addr: Option<AddrSpec>,
    pub path: Option<String>,
    #[serde(default)]
    pub paths: Vec<RawPathEntry>,
    #[serde(default)]
    pub secret_files: Vec<RawSecretFileSpec>,
    pub approle: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    pub auth_mount: Option<String>,
    pub auth_method: Option<String>,
    pub jwt_role: Option<String>,
    pub jwt_file: Option<PathBuf>,
    pub jwt_env: Option<String>,
    pub username: Option<String>,
    pub password_env: Option<String>,
    pub use_keyring: Option<bool>,
    pub wrap_token: Option<bool>,
    pub namespace: Option<String>,
    pub tls_skip_verify: Option<bool>,
    pub ca_cert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub request_id: Option<String>,
    pub only: Option<Vec<String>>,
    pub prefix: Option<String>,
    #[serde(default)]
    pub remap: BTreeMap<String, String>,
    #[serde(default)]
    pub required_keys: Vec<String>,
}

impl RawOpenBaoSpec {
    fn merge_from(&mut self, newer: RawOpenBaoSpec, base_dir: Option<&Path>) {
        if newer.addr.is_some() {
            self.addr = newer.addr;
        }
        if newer.path.is_some() || !newer.paths.is_empty() {
            self.path = newer.path;
            self.paths = newer.paths;
        }
        if !newer.secret_files.is_empty() {
            self.secret_files.extend(newer.secret_files);
        }
        if let Some(p) = newer.approle {
            self.approle = Some(resolve_relative_path(p, base_dir));
        }
        if let Some(p) = newer.token_file {
            self.token_file = Some(resolve_relative_path(p, base_dir));
        }
        if newer.auth_mount.is_some() {
            self.auth_mount = newer.auth_mount;
        }
        if newer.auth_method.is_some() {
            self.auth_method = newer.auth_method;
        }
        if newer.jwt_role.is_some() {
            self.jwt_role = newer.jwt_role;
        }
        if let Some(p) = newer.jwt_file {
            self.jwt_file = Some(resolve_relative_path(p, base_dir));
        }
        if newer.jwt_env.is_some() {
            self.jwt_env = newer.jwt_env;
        }
        if newer.username.is_some() {
            self.username = newer.username;
        }
        if newer.password_env.is_some() {
            self.password_env = newer.password_env;
        }
        if newer.use_keyring.is_some() {
            self.use_keyring = newer.use_keyring;
        }
        if newer.wrap_token.is_some() {
            self.wrap_token = newer.wrap_token;
        }
        if newer.namespace.is_some() {
            self.namespace = newer.namespace;
        }
        if newer.tls_skip_verify.is_some() {
            self.tls_skip_verify = newer.tls_skip_verify;
        }
        if let Some(p) = newer.ca_cert {
            self.ca_cert = Some(resolve_relative_path(p, base_dir));
        }
        if let Some(p) = newer.client_cert {
            self.client_cert = Some(resolve_relative_path(p, base_dir));
        }
        if let Some(p) = newer.client_key {
            self.client_key = Some(resolve_relative_path(p, base_dir));
        }
        if newer.request_id.is_some() {
            self.request_id = newer.request_id;
        }
        if newer.only.is_some() {
            self.only = newer.only;
        }
        if newer.prefix.is_some() {
            self.prefix = newer.prefix;
        }
        if !newer.remap.is_empty() {
            self.remap.extend(newer.remap);
        }
        if !newer.required_keys.is_empty() {
            for k in newer.required_keys {
                if !self.required_keys.contains(&k) {
                    self.required_keys.push(k);
                }
            }
        }
    }

    fn apply_defaults(&mut self, defaults: &RawOpenBaoSpec) {
        if self.addr.is_none() {
            self.addr = defaults.addr.clone();
        }
        let has_auth = self.approle.is_some()
            || self.token_file.is_some()
            || self.jwt_file.is_some()
            || self.jwt_env.is_some()
            || self.jwt_role.is_some()
            || self.username.is_some()
            || self.use_keyring == Some(true);
        if !has_auth {
            self.approle = defaults.approle.clone();
            self.token_file = defaults.token_file.clone();
            self.auth_method = self
                .auth_method
                .clone()
                .or_else(|| defaults.auth_method.clone());
            self.jwt_role = defaults.jwt_role.clone();
            self.jwt_file = defaults.jwt_file.clone();
            self.jwt_env = defaults.jwt_env.clone();
            self.username = defaults.username.clone();
            self.password_env = defaults.password_env.clone();
            self.use_keyring = defaults.use_keyring;
        }
        if self.auth_mount.is_none() {
            self.auth_mount = defaults.auth_mount.clone();
        }
        if self.wrap_token.is_none() {
            self.wrap_token = defaults.wrap_token;
        }
        if self.namespace.is_none() {
            self.namespace = defaults.namespace.clone();
        }
        if self.tls_skip_verify.is_none() {
            self.tls_skip_verify = defaults.tls_skip_verify;
        }
        if self.ca_cert.is_none() {
            self.ca_cert = defaults.ca_cert.clone();
        }
        if self.client_cert.is_none() && self.client_key.is_none() {
            self.client_cert = defaults.client_cert.clone();
            self.client_key = defaults.client_key.clone();
        }
        if self.request_id.is_none() {
            self.request_id = defaults.request_id.clone();
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedPathSpec {
    pub path: String,
    pub version: Option<u64>,
    pub optional: bool,
    pub kv_version: u8,
    pub only: Option<BTreeSet<String>>,
    pub prefix: Option<String>,
    pub remap: BTreeMap<String, String>,
}

impl ResolvedPathSpec {
    #[cfg(test)]
    pub fn simple(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            version: None,
            optional: false,
            kv_version: 2,
            only: None,
            prefix: None,
            remap: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedSecretFile {
    pub path: String,
    pub key: String,
    pub target: String,
    pub mode: u32,
    pub base64: bool,
    pub kv_version: u8,
    pub version: Option<u64>,
    pub optional: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedOpenBaoTarget {
    pub target_name: String,
    pub is_service: bool,
    pub addrs: Vec<String>,
    pub paths: Vec<ResolvedPathSpec>,
    pub secret_files: Vec<ResolvedSecretFile>,
    pub approle: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    pub auth_mount: String,
    pub auth_method: Option<String>,
    pub jwt_role: Option<String>,
    pub jwt_file: Option<PathBuf>,
    pub jwt_env: Option<String>,
    pub username: Option<String>,
    pub password_env: Option<String>,
    pub use_keyring: bool,
    pub wrap_token: bool,
    pub namespace: Option<String>,
    pub tls_skip_verify: bool,
    pub ca_cert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub request_id: Option<String>,
    pub only: Option<BTreeSet<String>>,
    pub prefix: Option<String>,
    pub remap: BTreeMap<String, String>,
    pub required_keys: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct ComposePlan {
    pub files: Vec<PathBuf>,
    pub top_level_interpolation: Option<ResolvedOpenBaoTarget>,
    pub services: Vec<ResolvedOpenBaoTarget>,
}

impl ComposePlan {
    pub fn has_any_targets(&self) -> bool {
        self.top_level_interpolation.is_some() || !self.services.is_empty()
    }
}

pub struct OverridePayload {
    pub yaml: String,
    pub env_vars: Vec<(String, Zeroizing<String>)>,
}

/// Resolves Compose files from explicit `-f` flags, `COMPOSE_FILE`, or standard
/// filenames in `project_directory` (or `.`).
pub fn resolve_compose_files(
    explicit_files: &[PathBuf],
    project_directory: Option<&Path>,
) -> Result<(Vec<PathBuf>, bool), BaoError> {
    if !explicit_files.is_empty() {
        return Ok((explicit_files.to_vec(), true));
    }

    if let Ok(compose_file_env) = env::var("COMPOSE_FILE") {
        let trimmed = compose_file_env.trim();
        if !trimmed.is_empty() {
            let sep = env::var("COMPOSE_PATH_SEPARATOR")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| if cfg!(windows) { ";" } else { ":" }.to_string());
            let files: Vec<PathBuf> = trimmed
                .split(&sep)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
            if !files.is_empty() {
                return Ok((files, false));
            }
        }
    }

    let base_dir = project_directory
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let candidates = [
        (
            "compose.yaml",
            &["compose.override.yaml", "compose.override.yml"][..],
        ),
        (
            "compose.yml",
            &["compose.override.yaml", "compose.override.yml"][..],
        ),
        (
            "docker-compose.yaml",
            &[
                "docker-compose.override.yaml",
                "docker-compose.override.yml",
            ][..],
        ),
        (
            "docker-compose.yml",
            &[
                "docker-compose.override.yaml",
                "docker-compose.override.yml",
            ][..],
        ),
    ];

    for (primary, overrides) in candidates {
        let primary_path = base_dir.join(primary);
        if primary_path.is_file() {
            let mut found = vec![primary_path];
            for ov in overrides {
                let ov_path = base_dir.join(ov);
                if ov_path.is_file() {
                    found.push(ov_path);
                    break;
                }
            }
            return Ok((found, false));
        }
    }

    Err(BaoError::ComposeNotFound { dir: base_dir })
}

pub fn load_compose_plan(files: &[PathBuf]) -> Result<ComposePlan, BaoError> {
    let mut top_spec: Option<RawOpenBaoSpec> = None;
    let mut service_specs: BTreeMap<String, RawOpenBaoSpec> = BTreeMap::new();

    for path in files {
        if path == Path::new("-") {
            return Err(BaoError::StdinConflict);
        }

        let content = fs::read_to_string(path).map_err(|source| BaoError::ComposeRead {
            path: path.clone(),
            source,
        })?;

        let doc: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&content).map_err(|source| BaoError::ComposeParse {
                path: path.clone(),
                source,
            })?;

        let Some(root_map) = doc.as_mapping() else {
            continue;
        };

        let compose_dir = path.parent().filter(|p| !p.as_os_str().is_empty());

        if let Some(raw_top) = root_map.get(serde_yaml_ng::Value::String("x-openbao".into())) {
            let parsed: RawOpenBaoSpec =
                serde_yaml_ng::from_value(raw_top.clone()).map_err(|e| {
                    BaoError::InvalidConfig {
                        location: format!("{} (top-level x-openbao)", path.display()),
                        message: e.to_string(),
                    }
                })?;
            match &mut top_spec {
                Some(existing) => existing.merge_from(parsed, compose_dir),
                None => {
                    let mut merged = RawOpenBaoSpec::default();
                    merged.merge_from(parsed, compose_dir);
                    top_spec = Some(merged);
                }
            }
        }

        if let Some(services_val) = root_map.get(serde_yaml_ng::Value::String("services".into()))
            && let Some(services_map) = services_val.as_mapping()
        {
            for (svc_key, svc_val) in services_map {
                let Some(svc_name) = svc_key.as_str() else {
                    continue;
                };
                let Some(svc_map) = svc_val.as_mapping() else {
                    continue;
                };
                if let Some(raw_svc) = svc_map.get(serde_yaml_ng::Value::String("x-openbao".into()))
                {
                    let parsed: RawOpenBaoSpec = serde_yaml_ng::from_value(raw_svc.clone())
                        .map_err(|e| BaoError::InvalidConfig {
                            location: format!(
                                "{} (services.{}.x-openbao)",
                                path.display(),
                                svc_name
                            ),
                            message: e.to_string(),
                        })?;
                    let entry = service_specs.entry(svc_name.to_string()).or_default();
                    entry.merge_from(parsed, compose_dir);
                }
            }
        }
    }

    let defaults = top_spec.clone().unwrap_or_default();

    let top_level_interpolation = if let Some(top) = top_spec {
        let paths = collect_paths(&top, "top-level x-openbao")?;
        if paths.is_empty() {
            None
        } else {
            Some(resolve_target("top-level".to_string(), false, top, paths)?)
        }
    } else {
        None
    };

    let mut services = Vec::with_capacity(service_specs.len());
    for (svc_name, mut spec) in service_specs {
        spec.apply_defaults(&defaults);
        let location = format!("services.{svc_name}.x-openbao");
        let paths = collect_paths(&spec, &location)?;
        if paths.is_empty() && spec.secret_files.is_empty() {
            return Err(BaoError::InvalidConfig {
                location,
                message: "must specify `path`, `paths`, or `secret_files`".to_string(),
            });
        }
        services.push(resolve_target(svc_name, true, spec, paths)?);
    }

    Ok(ComposePlan {
        files: files.to_vec(),
        top_level_interpolation,
        services,
    })
}

fn resolve_relative_path(path: PathBuf, compose_dir: Option<&Path>) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(stripped) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"))
    {
        return PathBuf::from(home).join(stripped);
    }
    if !raw.starts_with('/')
        && !raw.starts_with('\\')
        && path.is_relative()
        && let Some(dir) = compose_dir
    {
        return dir.join(path);
    }
    path
}

fn collect_paths(spec: &RawOpenBaoSpec, location: &str) -> Result<Vec<ResolvedPathSpec>, BaoError> {
    let mut out = Vec::new();
    for entry in &spec.paths {
        match entry {
            RawPathEntry::Simple(p) => {
                let normalized = normalize_kv_path(p);
                if normalized.is_empty() {
                    return Err(BaoError::InvalidConfig {
                        location: location.to_string(),
                        message: "empty entry in `paths`".to_string(),
                    });
                }
                out.push(ResolvedPathSpec {
                    path: normalized,
                    version: None,
                    optional: false,
                    kv_version: 2,
                    only: None,
                    prefix: None,
                    remap: BTreeMap::new(),
                });
            }
            RawPathEntry::Detailed(obj) => {
                let normalized = normalize_kv_path(&obj.path);
                if normalized.is_empty() {
                    return Err(BaoError::InvalidConfig {
                        location: location.to_string(),
                        message: "empty `path` in `paths` entry".to_string(),
                    });
                }
                let kv_version = obj.kv_version.unwrap_or(2);
                if kv_version != 1 && kv_version != 2 {
                    return Err(BaoError::InvalidConfig {
                        location: location.to_string(),
                        message: format!("invalid `kv_version` {kv_version} (expected 1 or 2)"),
                    });
                }
                out.push(ResolvedPathSpec {
                    path: normalized,
                    version: obj.version,
                    optional: obj.optional,
                    kv_version,
                    only: obj.only.as_ref().map(|keys| keys.iter().cloned().collect()),
                    prefix: obj.prefix.clone(),
                    remap: obj.remap.clone(),
                });
            }
        }
    }
    if let Some(p) = &spec.path {
        let normalized = normalize_kv_path(p);
        if normalized.is_empty() {
            return Err(BaoError::InvalidConfig {
                location: location.to_string(),
                message: "`path` cannot be empty".to_string(),
            });
        }
        out.push(ResolvedPathSpec {
            path: normalized,
            version: None,
            optional: false,
            kv_version: 2,
            only: None,
            prefix: None,
            remap: BTreeMap::new(),
        });
    }
    Ok(out)
}

pub fn normalize_kv_path(path: &str) -> String {
    let trimmed = path.trim().trim_start_matches('/');
    trimmed
        .strip_prefix("v1/")
        .unwrap_or(trimmed)
        .trim_start_matches('/')
        .to_string()
}

pub fn normalize_addrs(raw: Vec<String>, location: &str) -> Result<Vec<String>, BaoError> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let cleaned = item.trim().trim_end_matches('/').to_string();
        if cleaned.is_empty() {
            continue;
        }
        if !(cleaned.starts_with("http://") || cleaned.starts_with("https://")) {
            return Err(BaoError::InvalidConfig {
                location: location.to_string(),
                message: format!("OpenBao `addr` must start with http:// or https://: {cleaned}"),
            });
        }
        if !out.contains(&cleaned) {
            out.push(cleaned);
        }
    }
    if out.is_empty() {
        return Err(BaoError::MissingAddr {
            target: location.to_string(),
        });
    }
    Ok(out)
}

fn resolve_target(
    target_name: String,
    is_service: bool,
    spec: RawOpenBaoSpec,
    paths: Vec<ResolvedPathSpec>,
) -> Result<ResolvedOpenBaoTarget, BaoError> {
    let raw_addrs = if let Some(addr_spec) = spec.addr {
        addr_spec.into_vec()
    } else if let Some(env_addr) = non_empty_env("BAO_ADDR").or_else(|| non_empty_env("VAULT_ADDR"))
    {
        env_addr.split(',').map(String::from).collect()
    } else {
        return Err(BaoError::MissingAddr {
            target: target_name,
        });
    };
    let addrs = normalize_addrs(raw_addrs, &target_name)?;

    if spec.client_cert.is_some() != spec.client_key.is_some() {
        return Err(BaoError::InvalidConfig {
            location: target_name,
            message: "`client_cert` and `client_key` must both be set for mTLS".to_string(),
        });
    }

    let auth_method = spec
        .auth_method
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let Some(ref m) = auth_method
        && !matches!(
            m.as_str(),
            "approle" | "jwt" | "token" | "userpass" | "ldap" | "oidc" | "keyring"
        )
    {
        return Err(BaoError::InvalidConfig {
            location: target_name,
            message: format!(
                "unsupported `auth_method` `{m}` (expected approle, jwt, token, userpass, ldap, oidc, or keyring)"
            ),
        });
    }

    let default_mount = match auth_method.as_deref() {
        Some("jwt") => "jwt",
        Some("userpass") => "userpass",
        Some("ldap") => "ldap",
        Some("oidc") => "oidc",
        _ => "approle",
    };
    let auth_mount = spec
        .auth_mount
        .unwrap_or_else(|| default_mount.to_string())
        .trim()
        .trim_matches('/')
        .to_string();
    if auth_mount.is_empty() {
        return Err(BaoError::InvalidConfig {
            location: target_name,
            message: "`auth_mount` cannot be empty".to_string(),
        });
    }

    let mut secret_files = Vec::with_capacity(spec.secret_files.len());
    for sf in spec.secret_files {
        let normalized_path = normalize_kv_path(&sf.path);
        if normalized_path.is_empty() || sf.key.trim().is_empty() || sf.target.trim().is_empty() {
            return Err(BaoError::InvalidConfig {
                location: format!("{target_name}.secret_files"),
                message: "`path`, `key`, and `target` must all be non-empty".to_string(),
            });
        }
        let kv_version = sf.kv_version.unwrap_or(2);
        if kv_version != 1 && kv_version != 2 {
            return Err(BaoError::InvalidConfig {
                location: format!("{target_name}.secret_files"),
                message: format!("invalid `kv_version` {kv_version} (expected 1 or 2)"),
            });
        }
        let mode = crate::secrets_fs::parse_octal_mode(sf.mode.as_deref())?;
        secret_files.push(ResolvedSecretFile {
            path: normalized_path,
            key: sf.key.trim().to_string(),
            target: sf.target.trim().to_string(),
            mode,
            base64: sf.base64,
            kv_version,
            version: sf.version,
            optional: sf.optional,
        });
    }

    let only = spec.only.map(|keys| keys.into_iter().collect());
    let required_keys = spec
        .required_keys
        .into_iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();
    let request_id = spec
        .request_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| non_empty_env("DOCKER_BAO_REQUEST_ID"));

    Ok(ResolvedOpenBaoTarget {
        target_name,
        is_service,
        addrs,
        paths,
        secret_files,
        approle: spec.approle,
        token_file: spec.token_file,
        auth_mount,
        auth_method,
        jwt_role: spec.jwt_role.filter(|s| !s.trim().is_empty()),
        jwt_file: spec.jwt_file,
        jwt_env: spec.jwt_env.filter(|s| !s.trim().is_empty()),
        username: spec.username.filter(|s| !s.trim().is_empty()),
        password_env: spec.password_env.filter(|s| !s.trim().is_empty()),
        use_keyring: spec.use_keyring.unwrap_or(false),
        wrap_token: spec.wrap_token.unwrap_or(false),
        namespace: spec.namespace.filter(|s| !s.trim().is_empty()),
        tls_skip_verify: spec.tls_skip_verify.unwrap_or(false),
        ca_cert: spec.ca_cert,
        client_cert: spec.client_cert,
        client_key: spec.client_key,
        request_id,
        only,
        prefix: spec.prefix,
        remap: spec.remap,
        required_keys,
    })
}

fn non_empty_env(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

/// Applies `only`, `prefix`, and `remap` transforms to fetched secrets.
pub fn transform_map(
    raw: BTreeMap<String, Zeroizing<String>>,
    only: Option<&BTreeSet<String>>,
    prefix: Option<&str>,
    remap: &BTreeMap<String, String>,
    location: &str,
) -> Result<BTreeMap<String, Zeroizing<String>>, BaoError> {
    let mut out: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();

    for (key, value) in raw {
        if let Some(allowed) = only
            && !allowed.contains(&key)
        {
            continue;
        }

        let mapped_key = if let Some(renamed) = remap.get(&key) {
            renamed.clone()
        } else if let Some(p) = prefix {
            format!("{p}{key}")
        } else {
            key
        };

        if mapped_key.trim().is_empty() {
            return Err(BaoError::InvalidConfig {
                location: location.to_string(),
                message: "remap produced an empty environment variable name".to_string(),
            });
        }

        if out.contains_key(&mapped_key) {
            return Err(BaoError::InvalidConfig {
                location: location.to_string(),
                message: format!("duplicate target key `{mapped_key}` after remap/prefix"),
            });
        }

        out.insert(mapped_key, value);
    }

    Ok(out)
}

pub fn transform_keys(
    raw: BTreeMap<String, Zeroizing<String>>,
    target: &ResolvedOpenBaoTarget,
) -> Result<BTreeMap<String, Zeroizing<String>>, BaoError> {
    transform_map(
        raw,
        target.only.as_ref(),
        target.prefix.as_deref(),
        &target.remap,
        &target.target_name,
    )
}

pub fn validate_required_keys(
    present: &BTreeSet<String>,
    required: &BTreeSet<String>,
    target_name: &str,
) -> Result<(), BaoError> {
    let missing: Vec<String> = required
        .iter()
        .filter(|k| !present.contains(*k))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(BaoError::MissingRequiredKeys {
            target: target_name.to_string(),
            keys: missing,
        });
    }
    Ok(())
}

/// Builds an in-memory Docker Compose override YAML that maps each service's
/// OpenBao keys via isolated scoped environment variable placeholders
/// (`${__DOCKER_BAO_S0_K0}`), preventing cross-service secret leakage and
/// avoiding `$` interpolation issues in secret values.
pub fn build_override_payload(
    top_level: Option<BTreeMap<String, Zeroizing<String>>>,
    services: Vec<(String, BTreeMap<String, Zeroizing<String>>)>,
    file_mounts: BTreeMap<String, Vec<(PathBuf, String)>>,
    mask_values: bool,
) -> Result<OverridePayload, BaoError> {
    let mut env_vars: Vec<(String, Zeroizing<String>)> = Vec::new();

    if let Some(top_map) = top_level {
        for (k, v) in top_map {
            let injected = if mask_values {
                Zeroizing::new(MASK_VALUE.to_string())
            } else {
                v
            };
            env_vars.push((k, injected));
        }
    }

    let mut svc_envs: BTreeMap<String, BTreeMap<String, Zeroizing<String>>> = BTreeMap::new();
    for (svc_name, secrets) in services {
        svc_envs.insert(svc_name, secrets);
    }

    let mut all_services: BTreeSet<String> = svc_envs.keys().cloned().collect();
    all_services.extend(file_mounts.keys().cloned());

    let mut services_yaml = serde_yaml_ng::Mapping::new();
    for (svc_idx, svc_name) in all_services.into_iter().enumerate() {
        let mut svc_mapping = serde_yaml_ng::Mapping::new();

        if let Some(secrets) = svc_envs.remove(&svc_name)
            && !secrets.is_empty()
        {
            let mut env_mapping = serde_yaml_ng::Mapping::new();
            for (key_idx, (key, val)) in secrets.into_iter().enumerate() {
                let placeholder = format!("__DOCKER_BAO_S{svc_idx}_K{key_idx}");
                let ref_expr = format!("${{{placeholder}}}");
                env_mapping.insert(
                    serde_yaml_ng::Value::String(key),
                    serde_yaml_ng::Value::String(ref_expr),
                );
                let injected = if mask_values {
                    Zeroizing::new(MASK_VALUE.to_string())
                } else {
                    val
                };
                env_vars.push((placeholder, injected));
            }
            svc_mapping.insert(
                serde_yaml_ng::Value::String("environment".into()),
                serde_yaml_ng::Value::Mapping(env_mapping),
            );
        }

        if let Some(mounts) = file_mounts.get(&svc_name)
            && !mounts.is_empty()
        {
            let vol_seq: Vec<serde_yaml_ng::Value> = mounts
                .iter()
                .map(|(host, target)| {
                    serde_yaml_ng::Value::String(format!("{}:{}:ro", host.display(), target))
                })
                .collect();
            svc_mapping.insert(
                serde_yaml_ng::Value::String("volumes".into()),
                serde_yaml_ng::Value::Sequence(vol_seq),
            );
        }

        if !svc_mapping.is_empty() {
            services_yaml.insert(
                serde_yaml_ng::Value::String(svc_name),
                serde_yaml_ng::Value::Mapping(svc_mapping),
            );
        }
    }

    let yaml = if services_yaml.is_empty() {
        String::new()
    } else {
        let mut root = serde_yaml_ng::Mapping::new();
        root.insert(
            serde_yaml_ng::Value::String("services".into()),
            serde_yaml_ng::Value::Mapping(services_yaml),
        );
        serde_yaml_ng::to_string(&serde_yaml_ng::Value::Mapping(root)).map_err(|e| {
            BaoError::InvalidConfig {
                location: "override generation".to_string(),
                message: e.to_string(),
            }
        })?
    };

    Ok(OverridePayload { yaml, env_vars })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_temp_file(name: &str, content: &str) -> PathBuf {
        let mut dir = env::temp_dir();
        let pid = std::process::id();
        dir.push(format!("docker_bao_test_{pid}_{name}"));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("docker-compose.yml");
        fs::write(&file, content).unwrap();
        file
    }

    #[test]
    fn parses_top_level_defaults_and_service_overrides() {
        let yaml = r#"
x-openbao:
  addr: https://bao.example.com
  approle: /etc/openbao/shared.env

services:
  api:
    image: ghcr.io/example/api:latest
    x-openbao:
      paths:
        - secret/data/shared/prod
        - secret/data/prod/api
      approle: /etc/openbao/approle/api.env
  worker:
    image: ghcr.io/example/worker:latest
    x-openbao:
      path: /v1/secret/data/prod/worker
      tls_skip_verify: true
"#;
        let path = write_temp_file("parse_defaults", yaml);
        let plan = load_compose_plan(std::slice::from_ref(&path)).unwrap();
        fs::remove_dir_all(path.parent().unwrap()).ok();

        assert!(plan.top_level_interpolation.is_none());
        assert_eq!(plan.services.len(), 2);

        let api = &plan.services[0];
        assert_eq!(api.target_name, "api");
        assert_eq!(api.addrs, vec!["https://bao.example.com"]);
        assert_eq!(api.paths.len(), 2);
        assert_eq!(api.paths[0].path, "secret/data/shared/prod");
        assert_eq!(api.paths[1].path, "secret/data/prod/api");
        assert_eq!(
            api.approle.as_deref(),
            Some(Path::new("/etc/openbao/approle/api.env"))
        );
        assert!(!api.tls_skip_verify);

        let worker = &plan.services[1];
        assert_eq!(worker.target_name, "worker");
        assert_eq!(worker.addrs, vec!["https://bao.example.com"]);
        assert_eq!(worker.paths[0].path, "secret/data/prod/worker");
        assert_eq!(
            worker.approle.as_deref(),
            Some(Path::new("/etc/openbao/shared.env"))
        );
        assert!(worker.tls_skip_verify);
    }

    #[test]
    fn parses_ha_addrs_rich_paths_jwt_and_required_keys() {
        let yaml = r#"
services:
  api:
    image: alpine
    x-openbao:
      addr:
        - https://bao-1.example.com/
        - https://bao-2.example.com
      auth_method: jwt
      jwt_role: ci-deploy
      jwt_file: ./token.jwt
      required_keys:
        - DATABASE_URL
      paths:
        - path: secret/data/shared/db
          version: 3
          prefix: DB_
        - path: secret/override
          kv_version: 1
          optional: true
"#;
        let path = write_temp_file("rich_paths", yaml);
        let plan = load_compose_plan(std::slice::from_ref(&path)).unwrap();
        fs::remove_dir_all(path.parent().unwrap()).ok();

        let api = &plan.services[0];
        assert_eq!(
            api.addrs,
            vec!["https://bao-1.example.com", "https://bao-2.example.com"]
        );
        assert_eq!(api.auth_method.as_deref(), Some("jwt"));
        assert_eq!(api.auth_mount, "jwt");
        assert_eq!(api.jwt_role.as_deref(), Some("ci-deploy"));
        assert!(api.required_keys.contains("DATABASE_URL"));

        assert_eq!(api.paths[0].version, Some(3));
        assert_eq!(api.paths[0].prefix.as_deref(), Some("DB_"));
        assert_eq!(api.paths[0].kv_version, 2);
        assert!(!api.paths[0].optional);

        assert_eq!(api.paths[1].kv_version, 1);
        assert!(api.paths[1].optional);
    }

    #[test]
    fn rejects_unknown_x_openbao_fields() {
        let yaml = r#"
services:
  app:
    image: alpine
    x-openbao:
      addr: https://bao.example.com
      path: secret/data/app
      aproole: /tmp/typo.env
"#;
        let path = write_temp_file("unknown_field", yaml);
        let err = load_compose_plan(std::slice::from_ref(&path)).unwrap_err();
        fs::remove_dir_all(path.parent().unwrap()).ok();

        assert!(err.to_string().contains("invalid x-openbao configuration"));
    }

    #[test]
    fn transforms_only_prefix_and_remap() {
        let target = ResolvedOpenBaoTarget {
            target_name: "app".into(),
            is_service: true,
            addrs: vec!["https://bao.example.com".into()],
            paths: vec![ResolvedPathSpec::simple("secret/data/app")],
            secret_files: Vec::new(),
            approle: None,
            token_file: None,
            auth_mount: "approle".into(),
            auth_method: None,
            jwt_role: None,
            jwt_file: None,
            jwt_env: None,
            username: None,
            password_env: None,
            use_keyring: false,
            wrap_token: false,
            namespace: None,
            tls_skip_verify: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
            request_id: None,
            only: Some(
                ["DB_PASS", "API_KEY"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
            ),
            prefix: Some("APP_".into()),
            remap: [("DB_PASS".into(), "DATABASE_PASSWORD".into())]
                .into_iter()
                .collect(),
            required_keys: BTreeSet::new(),
        };

        let raw = [
            ("DB_PASS".into(), Zeroizing::new("s3cr3t".into())),
            ("API_KEY".into(), Zeroizing::new("k3y".into())),
            ("IGNORED".into(), Zeroizing::new("nope".into())),
        ]
        .into_iter()
        .collect();

        let out = transform_keys(raw, &target).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out["DATABASE_PASSWORD"].as_str(), "s3cr3t");
        assert_eq!(out["APP_API_KEY"].as_str(), "k3y");
        assert!(!out.contains_key("IGNORED"));
    }

    #[test]
    fn generates_isolated_override_yaml_and_masks_when_requested() {
        let svc_a = (
            "svc-a".into(),
            [("TOKEN".into(), Zeroizing::new("secret-a".into()))]
                .into_iter()
                .collect(),
        );
        let svc_b = (
            "svc-b".into(),
            [("TOKEN".into(), Zeroizing::new("secret-b$1".into()))]
                .into_iter()
                .collect(),
        );

        let masked = build_override_payload(
            None,
            vec![svc_a.clone(), svc_b.clone()],
            BTreeMap::new(),
            true,
        )
        .unwrap();
        assert!(!masked.yaml.contains("secret-a"));
        assert!(!masked.yaml.contains("secret-b"));
        assert!(masked.yaml.contains("${__DOCKER_BAO_S0_K0}"));
        assert!(masked.yaml.contains("${__DOCKER_BAO_S1_K0}"));
        assert_eq!(masked.env_vars[0].1.as_str(), MASK_VALUE);
        assert_eq!(masked.env_vars[1].1.as_str(), MASK_VALUE);

        let revealed =
            build_override_payload(None, vec![svc_a, svc_b], BTreeMap::new(), false).unwrap();
        assert_eq!(
            revealed.env_vars[0],
            (
                "__DOCKER_BAO_S0_K0".into(),
                Zeroizing::new("secret-a".into())
            )
        );
        assert_eq!(
            revealed.env_vars[1],
            (
                "__DOCKER_BAO_S1_K0".into(),
                Zeroizing::new("secret-b$1".into())
            )
        );
    }

    #[test]
    fn merges_multiple_compose_files_and_resolves_relative_approle() {
        let mut dir = env::temp_dir();
        dir.push(format!("docker_bao_multi_{}", std::process::id()));
        let sub = dir.join("prod");
        fs::create_dir_all(&sub).unwrap();

        let base = dir.join("docker-compose.yml");
        let prod = sub.join("compose.prod.yml");

        fs::write(
            &base,
            r#"
x-openbao:
  addr: https://bao.example.com
  path: secret/data/compose-interp
services:
  api:
    image: alpine
    x-openbao:
      path: secret/data/api-base
"#,
        )
        .unwrap();

        fs::write(
            &prod,
            r#"
services:
  api:
    x-openbao:
      approle: ./secrets/api.env
      paths:
        - secret/data/shared
        - secret/data/api-prod
"#,
        )
        .unwrap();

        let plan = load_compose_plan(&[base, prod]).unwrap();
        let expected_approle = sub.join("./secrets/api.env");
        fs::remove_dir_all(&dir).ok();

        let top = plan.top_level_interpolation.unwrap();
        assert_eq!(top.paths[0].path, "secret/data/compose-interp");

        assert_eq!(plan.services.len(), 1);
        let api = &plan.services[0];
        assert_eq!(api.addrs, vec!["https://bao.example.com"]);
        assert_eq!(api.paths.len(), 2);
        assert_eq!(api.paths[0].path, "secret/data/shared");
        assert_eq!(api.paths[1].path, "secret/data/api-prod");
        assert_eq!(api.approle.as_deref(), Some(expected_approle.as_path()));
    }

    #[test]
    fn validates_required_keys() {
        let present: BTreeSet<String> = ["A", "B"].into_iter().map(String::from).collect();
        let req_ok: BTreeSet<String> = ["A"].into_iter().map(String::from).collect();
        assert!(validate_required_keys(&present, &req_ok, "svc").is_ok());

        let req_bad: BTreeSet<String> = ["A", "C", "D"].into_iter().map(String::from).collect();
        let err = validate_required_keys(&present, &req_bad, "svc").unwrap_err();
        assert!(
            err.to_string()
                .starts_with("missing required key(s) for svc: C, D")
        );
    }
}
