use crate::auth_interactive::password_login;
use crate::compose::{
    ComposePlan, ResolvedOpenBaoTarget, ResolvedPathSpec, transform_keys, transform_map,
    validate_required_keys,
};
use crate::dotenv::parse_env_value;
use crate::error::BaoError;
use crate::keyring;
use crate::secrets_fs::{
    MaterializedFileMount, decode_base64, sanitize_segment, write_secret_file,
};
use reqwest::{Client, Method, RequestBuilder, Response};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

const USER_AGENT: &str = concat!("docker-bao/", env!("CARGO_PKG_VERSION"));
const MAX_RETRIES: u32 = 2;

#[derive(Debug, Clone, Copy, Default)]
pub struct ClientOptions {
    pub strict_perms: bool,
}

impl ClientOptions {
    pub fn from_env_and_flag(strict_perms_flag: bool) -> Self {
        let env_strict = env_flag_enabled("DOCKER_BAO_STRICT_PERMS");
        Self {
            strict_perms: strict_perms_flag || env_strict,
        }
    }
}

fn env_flag_enabled(name: &str) -> bool {
    env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

#[derive(Clone)]
pub struct AppRoleCredentials {
    pub role_id: Zeroizing<String>,
    pub secret_id: Zeroizing<String>,
}

impl fmt::Debug for AppRoleCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppRoleCredentials")
            .field("role_id", &"[REDACTED]")
            .field("secret_id", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum AuthKindKey {
    AppRoleFile(PathBuf),
    AppRoleEnv,
    JwtFile(PathBuf, String),
    JwtEnv(String, String),
    Userpass(String),
    Keyring,
    TokenFile(PathBuf),
    TokenEnv,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ClientConfigKey {
    addrs: Vec<String>,
    namespace: Option<String>,
    tls_skip_verify: bool,
    ca_cert: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    request_id: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    client: ClientConfigKey,
    auth_mount: String,
    auth_kind: AuthKindKey,
}

enum AuthMaterial {
    AppRole {
        creds: AppRoleCredentials,
        unwrap_secret_id: bool,
    },
    Jwt {
        role: String,
        jwt: Zeroizing<String>,
    },
    Userpass {
        username: String,
        password: Zeroizing<String>,
    },
    StaticToken(Zeroizing<String>),
}

struct SessionToken {
    token: Zeroizing<String>,
    owned_by_us: bool,
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionToken")
            .field("token", &"[REDACTED]")
            .field("owned_by_us", &self.owned_by_us)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PathCheckResult {
    pub path: String,
    pub version: Option<u64>,
    pub optional: bool,
    pub skipped: bool,
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetCheckResult {
    pub target_name: String,
    pub is_service: bool,
    pub addr: String,
    pub auth_description: String,
    pub paths: Vec<PathCheckResult>,
    pub final_keys: Vec<String>,
}

pub struct FetchedPlanSecrets {
    pub top_level: Option<BTreeMap<String, Zeroizing<String>>>,
    pub services: Vec<(String, BTreeMap<String, Zeroizing<String>>)>,
    pub file_mounts: Vec<MaterializedFileMount>,
}

pub struct FetchedSinglePath {
    pub addr: String,
    pub data: BTreeMap<String, Zeroizing<String>>,
    pub version: Option<u64>,
}

#[derive(Serialize)]
struct AppRoleLoginRequest<'a> {
    role_id: &'a str,
    secret_id: &'a str,
}

#[derive(Serialize)]
struct JwtLoginRequest<'a> {
    role: &'a str,
    jwt: &'a str,
}

#[derive(Serialize)]
struct Kv2WriteOptions {
    cas: u64,
}

#[derive(Serialize)]
struct Kv2WriteRequest<'a> {
    data: &'a serde_json::Map<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    options: Option<Kv2WriteOptions>,
}

#[derive(Deserialize)]
struct AuthResponse {
    auth: Option<AuthBlock>,
}

#[derive(Deserialize)]
struct AuthBlock {
    client_token: Option<String>,
}

#[derive(Deserialize)]
struct UnwrapResponse {
    data: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct Kv2ReadResponse {
    data: Option<Kv2DataEnvelope>,
}

#[derive(Deserialize)]
struct Kv2DataEnvelope {
    data: Option<serde_json::Map<String, serde_json::Value>>,
    metadata: Option<Kv2Metadata>,
}

#[derive(Deserialize)]
struct Kv2Metadata {
    version: Option<u64>,
}

#[derive(Deserialize)]
struct Kv1ReadResponse {
    data: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct Kv2WriteResponse {
    data: Option<Kv2Metadata>,
}

pub fn check_file_permissions(path: &Path, strict_perms: bool) -> Result<(), BaoError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|source| BaoError::CredFileRead {
            path: path.to_path_buf(),
            source,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            if strict_perms {
                return Err(BaoError::InsecureFilePerms {
                    path: path.to_path_buf(),
                    mode,
                });
            }
            eprintln!(
                "docker-bao: warning: {} has permissions {:04o} (recommend chmod 600)",
                path.display(),
                mode
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, strict_perms);
    }
    Ok(())
}

pub fn parse_approle_file(path: &Path) -> Result<AppRoleCredentials, BaoError> {
    let raw =
        Zeroizing::new(
            fs::read_to_string(path).map_err(|source| BaoError::CredFileRead {
                path: path.to_path_buf(),
                source,
            })?,
        );

    let mut role_id: Option<Zeroizing<String>> = None;
    let mut secret_id: Option<Zeroizing<String>> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);

        let Some((key, val_raw)) = body.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = parse_env_value(val_raw.trim());

        match key {
            "BAO_ROLE_ID" if !val.is_empty() => {
                role_id = Some(val);
            }
            "BAO_SECRET_ID" | "BAO_WRAPPED_SECRET_ID" if !val.is_empty() => {
                secret_id = Some(val);
            }
            _ => {}
        }
    }

    let role_id = role_id.ok_or_else(|| BaoError::CredFileParse {
        path: path.to_path_buf(),
        message: "missing non-empty BAO_ROLE_ID".to_string(),
    })?;
    let secret_id = secret_id.ok_or_else(|| BaoError::CredFileParse {
        path: path.to_path_buf(),
        message: "missing non-empty BAO_SECRET_ID".to_string(),
    })?;

    Ok(AppRoleCredentials { role_id, secret_id })
}

fn read_single_line_secret(path: &Path, label: &str) -> Result<Zeroizing<String>, BaoError> {
    let raw =
        Zeroizing::new(
            fs::read_to_string(path).map_err(|source| BaoError::CredFileRead {
                path: path.to_path_buf(),
                source,
            })?,
        );
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BaoError::CredFileParse {
            path: path.to_path_buf(),
            message: format!("{label} file is empty"),
        });
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

fn resolve_auth(
    target: &ResolvedOpenBaoTarget,
    opts: ClientOptions,
) -> Result<(AuthKindKey, AuthMaterial, String), BaoError> {
    if matches!(target.auth_method.as_deref(), Some("userpass" | "ldap"))
        || target.username.is_some()
    {
        let username = target
            .username
            .clone()
            .or_else(|| env::var("BAO_USERNAME").ok())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| BaoError::InvalidConfig {
                location: target.target_name.clone(),
                message: "userpass/ldap auth requires `username` or BAO_USERNAME".to_string(),
            })?;
        let pass_env = target
            .password_env
            .clone()
            .unwrap_or_else(|| "BAO_PASSWORD".to_string());
        let password = env::var(&pass_env)
            .ok()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .ok_or_else(|| BaoError::InvalidConfig {
                location: target.target_name.clone(),
                message: format!("userpass/ldap auth requires env var `{pass_env}`"),
            })?;
        return Ok((
            AuthKindKey::Userpass(username.clone()),
            AuthMaterial::Userpass { username, password },
            format!(
                "{} ({})",
                target.auth_method.as_deref().unwrap_or("userpass"),
                target.auth_mount
            ),
        ));
    }

    if target.auth_method.as_deref() == Some("jwt")
        || target.jwt_file.is_some()
        || target.jwt_env.is_some()
        || target.jwt_role.is_some()
    {
        let role = target
            .jwt_role
            .clone()
            .or_else(|| env::var("BAO_JWT_ROLE").ok())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| BaoError::InvalidConfig {
                location: target.target_name.clone(),
                message: "JWT auth requires `jwt_role` or BAO_JWT_ROLE".to_string(),
            })?;

        if let Some(jwt_path) = &target.jwt_file {
            check_file_permissions(jwt_path, opts.strict_perms)?;
            let jwt = read_single_line_secret(jwt_path, "JWT")?;
            return Ok((
                AuthKindKey::JwtFile(jwt_path.clone(), role.clone()),
                AuthMaterial::Jwt { role, jwt },
                format!("jwt file ({})", jwt_path.display()),
            ));
        }

        let env_name = target
            .jwt_env
            .clone()
            .unwrap_or_else(|| "BAO_JWT".to_string());
        if let Ok(jwt_val) = env::var(&env_name)
            && !jwt_val.trim().is_empty()
        {
            return Ok((
                AuthKindKey::JwtEnv(env_name.clone(), role.clone()),
                AuthMaterial::Jwt {
                    role,
                    jwt: Zeroizing::new(jwt_val.trim().to_string()),
                },
                format!("jwt env ({env_name})"),
            ));
        }

        return Err(BaoError::MissingAuth {
            target: target.target_name.clone(),
        });
    }

    if let Some(approle_path) = &target.approle {
        check_file_permissions(approle_path, opts.strict_perms)?;
        let creds = parse_approle_file(approle_path)?;
        return Ok((
            AuthKindKey::AppRoleFile(approle_path.clone()),
            AuthMaterial::AppRole {
                creds,
                unwrap_secret_id: target.wrap_token,
            },
            format!("approle file ({})", approle_path.display()),
        ));
    }

    if let Some(token_path) = &target.token_file {
        check_file_permissions(token_path, opts.strict_perms)?;
        let tok = read_single_line_secret(token_path, "token")?;
        return Ok((
            AuthKindKey::TokenFile(token_path.clone()),
            AuthMaterial::StaticToken(tok),
            format!("token file ({})", token_path.display()),
        ));
    }

    if let Ok(role_id) = env::var("BAO_ROLE_ID")
        && !role_id.trim().is_empty()
    {
        if let Ok(wrapped) = env::var("BAO_WRAPPED_SECRET_ID")
            && !wrapped.trim().is_empty()
        {
            return Ok((
                AuthKindKey::AppRoleEnv,
                AuthMaterial::AppRole {
                    creds: AppRoleCredentials {
                        role_id: Zeroizing::new(role_id.trim().to_string()),
                        secret_id: Zeroizing::new(wrapped.trim().to_string()),
                    },
                    unwrap_secret_id: true,
                },
                "approle env (wrapped secret_id)".to_string(),
            ));
        }
        if let Ok(secret_id) = env::var("BAO_SECRET_ID")
            && !secret_id.trim().is_empty()
        {
            return Ok((
                AuthKindKey::AppRoleEnv,
                AuthMaterial::AppRole {
                    creds: AppRoleCredentials {
                        role_id: Zeroizing::new(role_id.trim().to_string()),
                        secret_id: Zeroizing::new(secret_id.trim().to_string()),
                    },
                    unwrap_secret_id: target.wrap_token,
                },
                "approle env (BAO_ROLE_ID/BAO_SECRET_ID)".to_string(),
            ));
        }
    }

    if let Ok(tok) = env::var("BAO_TOKEN").or_else(|_| env::var("VAULT_TOKEN"))
        && !tok.trim().is_empty()
    {
        return Ok((
            AuthKindKey::TokenEnv,
            AuthMaterial::StaticToken(Zeroizing::new(tok.trim().to_string())),
            "token env (BAO_TOKEN)".to_string(),
        ));
    }

    if target.use_keyring || matches!(target.auth_method.as_deref(), Some("oidc" | "keyring")) {
        for addr in &target.addrs {
            if let Some(tok) = keyring::get_token(addr, target.namespace.as_deref())? {
                return Ok((
                    AuthKindKey::Keyring,
                    AuthMaterial::StaticToken(tok),
                    format!("os keyring ({addr})"),
                ));
            }
        }
    }

    Err(BaoError::MissingAuth {
        target: target.target_name.clone(),
    })
}

pub fn build_http_client_for_target(
    target: &ResolvedOpenBaoTarget,
    opts: ClientOptions,
) -> Result<Client, BaoError> {
    let cfg = client_config_from_target(target);
    build_http_client(&cfg, &target.target_name, opts)
}

pub async fn revoke_token_once(
    target: &ResolvedOpenBaoTarget,
    token: &Zeroizing<String>,
    opts: ClientOptions,
) {
    if let Ok(client) = build_http_client_for_target(target, opts) {
        for addr in &target.addrs {
            revoke_self(
                &client,
                addr,
                target.namespace.as_deref(),
                target.request_id.as_deref(),
                token,
            )
            .await;
        }
    }
}

fn build_http_client(
    cfg: &ClientConfigKey,
    target_name: &str,
    opts: ClientOptions,
) -> Result<Client, BaoError> {
    let mut builder = Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(10));

    if cfg.tls_skip_verify {
        if env_flag_enabled("DOCKER_BAO_FORBID_INSECURE") {
            return Err(BaoError::InsecureTlsForbidden {
                target: target_name.to_string(),
            });
        }
        eprintln!("docker-bao: warning: tls_skip_verify is enabled for `{target_name}`");
        builder = builder.danger_accept_invalid_certs(true);
    }

    if let Some(ca_path) = &cfg.ca_cert {
        let pem = fs::read(ca_path).map_err(|e| BaoError::CaCert {
            path: ca_path.clone(),
            message: e.to_string(),
        })?;
        let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| BaoError::CaCert {
            path: ca_path.clone(),
            message: e.to_string(),
        })?;
        builder = builder.add_root_certificate(cert);
    }

    if let (Some(cert_path), Some(key_path)) = (&cfg.client_cert, &cfg.client_key) {
        check_file_permissions(key_path, opts.strict_perms)?;
        let cert_pem = fs::read(cert_path).map_err(|e| BaoError::ClientIdentity {
            cert: cert_path.clone(),
            key: key_path.clone(),
            message: e.to_string(),
        })?;
        let key_pem = Zeroizing::new(fs::read(key_path).map_err(|e| BaoError::ClientIdentity {
            cert: cert_path.clone(),
            key: key_path.clone(),
            message: e.to_string(),
        })?);
        let mut combined = Zeroizing::new(Vec::with_capacity(cert_pem.len() + key_pem.len() + 1));
        combined.extend_from_slice(&cert_pem);
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        combined.extend_from_slice(&key_pem);
        let identity =
            reqwest::Identity::from_pem(&combined).map_err(|e| BaoError::ClientIdentity {
                cert: cert_path.clone(),
                key: key_path.clone(),
                message: e.to_string(),
            })?;
        builder = builder.identity(identity);
    }

    builder.build().map_err(|source| BaoError::Http {
        context: cfg.addrs.join(","),
        source,
    })
}

fn is_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 502..=504)
}

fn is_failover_status(status: u16) -> bool {
    matches!(status, 502..=504)
}

fn retry_delay(resp: Option<&Response>, attempt: u32) -> Duration {
    if let Some(r) = resp
        && let Some(val) = r.headers().get("retry-after")
        && let Ok(s) = val.to_str()
        && let Ok(secs) = s.trim().parse::<u64>()
    {
        return Duration::from_secs(secs.min(5));
    }
    Duration::from_millis(200 * u64::from(attempt + 1))
}

async fn sleep_ms(duration: Duration) {
    let _ = tokio::task::spawn_blocking(move || {
        std::thread::sleep(duration);
    })
    .await;
}

fn apply_common_headers(
    mut req: RequestBuilder,
    namespace: Option<&str>,
    request_id: Option<&str>,
) -> RequestBuilder {
    if let Some(ns) = namespace {
        req = req.header("X-Vault-Namespace", ns);
    }
    if let Some(rid) = request_id {
        req = req.header("X-Request-ID", rid);
    }
    req
}

async fn send_with_retry<F>(context: &str, mut build: F) -> Result<Response, BaoError>
where
    F: FnMut() -> RequestBuilder,
{
    let mut attempt = 0;
    loop {
        match build().send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if is_retryable_status(code) && attempt < MAX_RETRIES {
                    let delay = retry_delay(Some(&resp), attempt);
                    attempt += 1;
                    sleep_ms(delay).await;
                    continue;
                }
                return Ok(resp);
            }
            Err(err) => {
                if attempt < MAX_RETRIES && (err.is_connect() || err.is_timeout()) {
                    let delay = retry_delay(None, attempt);
                    attempt += 1;
                    sleep_ms(delay).await;
                    continue;
                }
                return Err(BaoError::Http {
                    context: context.to_string(),
                    source: err,
                });
            }
        }
    }
}

async fn unwrap_secret_id(
    client: &Client,
    addr: &str,
    namespace: Option<&str>,
    request_id: Option<&str>,
    wrap_token: &Zeroizing<String>,
) -> Result<Zeroizing<String>, BaoError> {
    let endpoint = "/v1/sys/wrapping/unwrap";
    let url = format!("{addr}{endpoint}");
    let resp = send_with_retry(endpoint, || {
        apply_common_headers(
            client
                .post(&url)
                .header("X-Vault-Token", wrap_token.as_str()),
            namespace,
            request_id,
        )
    })
    .await?;

    let status = resp.status();
    if !status.is_success() {
        return Err(BaoError::ApiStatus {
            status: status.as_u16(),
            endpoint: endpoint.to_string(),
        });
    }

    let parsed: UnwrapResponse = resp.json().await.map_err(|_| BaoError::ApiMalformed {
        endpoint: endpoint.to_string(),
        message: "invalid JSON in unwrap response".to_string(),
    })?;
    let secret_id = parsed
        .data
        .and_then(|mut m| m.remove("secret_id"))
        .and_then(|v| v.as_str().map(String::from))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BaoError::ApiMalformed {
            endpoint: endpoint.to_string(),
            message: "missing data.secret_id in unwrap response".to_string(),
        })?;

    Ok(Zeroizing::new(secret_id))
}

async fn login_approle(
    client: &Client,
    addr: &str,
    auth_mount: &str,
    namespace: Option<&str>,
    request_id: Option<&str>,
    creds: &AppRoleCredentials,
    unwrap: bool,
) -> Result<SessionToken, BaoError> {
    let real_secret_id = if unwrap {
        unwrap_secret_id(client, addr, namespace, request_id, &creds.secret_id).await?
    } else {
        creds.secret_id.clone()
    };

    let endpoint = format!("/v1/auth/{auth_mount}/login");
    let url = format!("{addr}{endpoint}");
    let body = AppRoleLoginRequest {
        role_id: creds.role_id.as_str(),
        secret_id: real_secret_id.as_str(),
    };

    let resp = send_with_retry(&endpoint, || {
        apply_common_headers(client.post(&url).json(&body), namespace, request_id)
    })
    .await?;

    let status = resp.status();
    if !status.is_success() {
        return Err(BaoError::ApiStatus {
            status: status.as_u16(),
            endpoint,
        });
    }

    parse_auth_token_response(resp, &endpoint).await
}

async fn login_jwt(
    client: &Client,
    addr: &str,
    auth_mount: &str,
    namespace: Option<&str>,
    request_id: Option<&str>,
    role: &str,
    jwt: &Zeroizing<String>,
) -> Result<SessionToken, BaoError> {
    let endpoint = format!("/v1/auth/{auth_mount}/login");
    let url = format!("{addr}{endpoint}");
    let body = JwtLoginRequest {
        role,
        jwt: jwt.as_str(),
    };

    let resp = send_with_retry(&endpoint, || {
        apply_common_headers(client.post(&url).json(&body), namespace, request_id)
    })
    .await?;

    let status = resp.status();
    if !status.is_success() {
        return Err(BaoError::ApiStatus {
            status: status.as_u16(),
            endpoint,
        });
    }

    parse_auth_token_response(resp, &endpoint).await
}

async fn parse_auth_token_response(
    resp: Response,
    endpoint: &str,
) -> Result<SessionToken, BaoError> {
    let parsed: AuthResponse = resp.json().await.map_err(|_| BaoError::ApiMalformed {
        endpoint: endpoint.to_string(),
        message: "invalid JSON in auth login response".to_string(),
    })?;

    let token = parsed
        .auth
        .and_then(|a| a.client_token)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| BaoError::ApiMalformed {
            endpoint: endpoint.to_string(),
            message: "missing auth.client_token in login response".to_string(),
        })?;

    Ok(SessionToken {
        token: Zeroizing::new(token),
        owned_by_us: true,
    })
}

async fn revoke_self(
    client: &Client,
    addr: &str,
    namespace: Option<&str>,
    request_id: Option<&str>,
    token: &Zeroizing<String>,
) {
    let url = format!("{addr}/v1/auth/token/revoke-self");
    let req = apply_common_headers(
        client.post(&url).header("X-Vault-Token", token.as_str()),
        namespace,
        request_id,
    );
    let _ = req.send().await;
}

fn json_map_to_env(
    data_map: serde_json::Map<String, serde_json::Value>,
) -> BTreeMap<String, Zeroizing<String>> {
    let mut out = BTreeMap::new();
    for (k, v) in data_map {
        let string_val = match v {
            serde_json::Value::String(s) => s,
            serde_json::Value::Null => String::new(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            other => serde_json::to_string(&other).unwrap_or_default(),
        };
        out.insert(k, Zeroizing::new(string_val));
    }
    out
}

async fn read_secret_path(
    client: &Client,
    addr: &str,
    namespace: Option<&str>,
    request_id: Option<&str>,
    token: &Zeroizing<String>,
    spec: &ResolvedPathSpec,
) -> Result<Option<(BTreeMap<String, Zeroizing<String>>, Option<u64>)>, BaoError> {
    let endpoint = if spec.kv_version == 2
        && let Some(ver) = spec.version
    {
        format!("/v1/{}?version={ver}", spec.path)
    } else {
        format!("/v1/{}", spec.path)
    };
    let url = format!("{addr}{endpoint}");

    let resp = send_with_retry(&endpoint, || {
        apply_common_headers(
            client.get(&url).header("X-Vault-Token", token.as_str()),
            namespace,
            request_id,
        )
    })
    .await?;

    let status = resp.status().as_u16();
    if status == 404 && spec.optional {
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(BaoError::ApiStatus { status, endpoint });
    }

    if spec.kv_version == 1 {
        let parsed: Kv1ReadResponse = resp.json().await.map_err(|_| BaoError::ApiMalformed {
            endpoint: endpoint.clone(),
            message: "invalid JSON in KV v1 response".to_string(),
        })?;
        let data_map = parsed.data.ok_or_else(|| BaoError::ApiMalformed {
            endpoint,
            message: "missing .data object in KV v1 response".to_string(),
        })?;
        return Ok(Some((json_map_to_env(data_map), None)));
    }

    let parsed: Kv2ReadResponse = resp.json().await.map_err(|_| BaoError::ApiMalformed {
        endpoint: endpoint.clone(),
        message: "invalid JSON in KV v2 response".to_string(),
    })?;
    let env = parsed.data.ok_or_else(|| BaoError::ApiMalformed {
        endpoint: endpoint.clone(),
        message: "missing .data object in KV v2 response".to_string(),
    })?;
    let version = env.metadata.and_then(|m| m.version);
    let data_map = env.data.ok_or_else(|| BaoError::ApiMalformed {
        endpoint,
        message: "missing .data.data object (secret may be deleted or not KV v2)".to_string(),
    })?;

    Ok(Some((json_map_to_env(data_map), version)))
}

#[allow(clippy::too_many_arguments)]
async fn write_kv2_path_inner(
    client: &Client,
    addr: &str,
    namespace: Option<&str>,
    request_id: Option<&str>,
    token: &Zeroizing<String>,
    path: &str,
    data: &BTreeMap<String, Zeroizing<String>>,
    cas_version: Option<u64>,
) -> Result<Option<u64>, BaoError> {
    let endpoint = format!("/v1/{path}");
    let url = format!("{addr}{endpoint}");

    let mut json_map = serde_json::Map::with_capacity(data.len());
    for (k, v) in data {
        json_map.insert(k.clone(), serde_json::Value::String(v.as_str().to_string()));
    }
    let body = Kv2WriteRequest {
        data: &json_map,
        options: cas_version.map(|cas| Kv2WriteOptions { cas }),
    };

    let resp = send_with_retry(&endpoint, || {
        apply_common_headers(
            client
                .request(Method::POST, &url)
                .header("X-Vault-Token", token.as_str())
                .json(&body),
            namespace,
            request_id,
        )
    })
    .await?;

    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(BaoError::ApiStatus { status, endpoint });
    }
    if status == 204 {
        return Ok(None);
    }

    let parsed: Kv2WriteResponse = resp.json().await.map_err(|_| BaoError::ApiMalformed {
        endpoint,
        message: "invalid JSON in KV v2 write response".to_string(),
    })?;
    Ok(parsed.data.and_then(|m| m.version))
}

struct ActiveSession {
    client: Client,
    addr: String,
    namespace: Option<String>,
    request_id: Option<String>,
    token: SessionToken,
}

pub async fn fetch_plan_secrets(
    plan: &ComposePlan,
    shm_root: Option<&Path>,
    opts: ClientOptions,
) -> Result<FetchedPlanSecrets, BaoError> {
    let mut targets: Vec<&ResolvedOpenBaoTarget> = Vec::new();
    if let Some(top) = &plan.top_level_interpolation {
        targets.push(top);
    }
    for svc in &plan.services {
        targets.push(svc);
    }

    let mut sessions: HashMap<SessionKey, ActiveSession> = HashMap::new();

    let result: Result<FetchedPlanSecrets, BaoError> = async {
        let mut top_level: Option<BTreeMap<String, Zeroizing<String>>> = None;
        let mut services: Vec<(String, BTreeMap<String, Zeroizing<String>>)> = Vec::new();
        let mut file_mounts: Vec<MaterializedFileMount> = Vec::new();

        for target in targets {
            let (raw_merged, _, _) =
                fetch_target_raw_with_report(&mut sessions, target, opts).await?;
            let transformed = transform_keys(raw_merged, target)?;
            let present = transformed.keys().cloned().collect();
            validate_required_keys(&present, &target.required_keys, &target.target_name)?;
            if target.is_service {
                if !target.secret_files.is_empty() {
                    let (session, _) = ensure_session(&mut sessions, target, opts).await?;
                    for (idx, sf) in target.secret_files.iter().enumerate() {
                        let spec = ResolvedPathSpec {
                            path: sf.path.clone(),
                            version: sf.version,
                            optional: sf.optional,
                            kv_version: sf.kv_version,
                            only: None,
                            prefix: None,
                            remap: BTreeMap::new(),
                        };
                        let fetched = read_secret_path(
                            &session.client,
                            &session.addr,
                            session.namespace.as_deref(),
                            session.request_id.as_deref(),
                            &session.token.token,
                            &spec,
                        )
                        .await?;
                        let Some((map, _)) = fetched else {
                            continue;
                        };
                        let Some(raw_val) = map.get(&sf.key) else {
                            if sf.optional {
                                continue;
                            }
                            return Err(BaoError::MissingRequiredKeys {
                                target: format!("{}.secret_files", target.target_name),
                                keys: vec![sf.key.clone()],
                            });
                        };
                        let fname = Path::new(&sf.target)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("secret");
                        let host_path = match shm_root {
                            Some(root) => {
                                let p = root
                                    .join(sanitize_segment(&target.target_name))
                                    .join(format!("{idx}_{}", sanitize_segment(fname)));
                                if sf.base64 {
                                    let decoded = decode_base64(raw_val.as_str())?;
                                    write_secret_file(&p, decoded.as_slice(), sf.mode)?;
                                } else {
                                    write_secret_file(&p, raw_val.as_bytes(), sf.mode)?;
                                }
                                p
                            }
                            None => PathBuf::from(format!(
                                "/dev/shm/docker-bao-preview/{}/{idx}_{}",
                                sanitize_segment(&target.target_name),
                                sanitize_segment(fname)
                            )),
                        };
                        file_mounts.push(MaterializedFileMount {
                            service: target.target_name.clone(),
                            host_path,
                            container_target: sf.target.clone(),
                        });
                    }
                }
                services.push((target.target_name.clone(), transformed));
            } else {
                top_level = Some(transformed);
            }
        }

        Ok(FetchedPlanSecrets {
            top_level,
            services,
            file_mounts,
        })
    }
    .await;

    revoke_all_sessions(&mut sessions).await;
    result
}

pub async fn check_plan(
    plan: &ComposePlan,
    opts: ClientOptions,
) -> Result<Vec<TargetCheckResult>, BaoError> {
    let mut targets: Vec<&ResolvedOpenBaoTarget> = Vec::new();
    if let Some(top) = &plan.top_level_interpolation {
        targets.push(top);
    }
    for svc in &plan.services {
        targets.push(svc);
    }

    let mut sessions: HashMap<SessionKey, ActiveSession> = HashMap::new();

    let result: Result<Vec<TargetCheckResult>, BaoError> = async {
        let mut reports = Vec::with_capacity(targets.len());

        for target in targets {
            let (raw_merged, auth_desc, path_reports) =
                fetch_target_raw_with_report(&mut sessions, target, opts).await?;
            let transformed = transform_keys(raw_merged, target)?;
            let present = transformed.keys().cloned().collect();
            validate_required_keys(&present, &target.required_keys, &target.target_name)?;
            let addr = active_addr_for_target(&sessions, target);
            let final_keys = transformed.into_keys().collect();
            reports.push(TargetCheckResult {
                target_name: target.target_name.clone(),
                is_service: target.is_service,
                addr,
                auth_description: auth_desc,
                paths: path_reports,
                final_keys,
            });
        }

        Ok(reports)
    }
    .await;

    revoke_all_sessions(&mut sessions).await;
    result
}

/// Fetches a single KV v2 path (with metadata version) for `diff` or `push`.
/// If the path does not yet exist (404), returns an empty map with `version: None` when `allow_missing` is true.
pub async fn fetch_single_path(
    target: &ResolvedOpenBaoTarget,
    path_spec: &ResolvedPathSpec,
    allow_missing: bool,
    opts: ClientOptions,
) -> Result<FetchedSinglePath, BaoError> {
    let mut sessions: HashMap<SessionKey, ActiveSession> = HashMap::new();
    let result = async {
        let (session, _) = ensure_session(&mut sessions, target, opts).await?;
        let mut spec = path_spec.clone();
        if allow_missing {
            spec.optional = true;
        }
        let fetched = read_secret_path(
            &session.client,
            &session.addr,
            session.namespace.as_deref(),
            session.request_id.as_deref(),
            &session.token.token,
            &spec,
        )
        .await?;
        let (data, version) = fetched.unwrap_or_default();
        Ok(FetchedSinglePath {
            addr: session.addr.clone(),
            data,
            version,
        })
    }
    .await;

    revoke_all_sessions(&mut sessions).await;
    result
}

/// Fetches a single KV v2 path using an explicit token (never writes to disk or mutates env).
pub async fn fetch_single_path_with_token(
    target: &ResolvedOpenBaoTarget,
    path_spec: &ResolvedPathSpec,
    token: &Zeroizing<String>,
    allow_missing: bool,
    opts: ClientOptions,
) -> Result<FetchedSinglePath, BaoError> {
    let cfg = client_config_from_target(target);
    let client = build_http_client(&cfg, &target.target_name, opts)?;
    let mut spec = path_spec.clone();
    if allow_missing {
        spec.optional = true;
    }
    let mut last_err: Option<BaoError> = None;

    for addr in &target.addrs {
        match read_secret_path(
            &client,
            addr,
            target.namespace.as_deref(),
            target.request_id.as_deref(),
            token,
            &spec,
        )
        .await
        {
            Ok(fetched) => {
                let (data, version) = fetched.unwrap_or_default();
                return Ok(FetchedSinglePath {
                    addr: addr.clone(),
                    data,
                    version,
                });
            }
            Err(err) => {
                let should_failover = match &err {
                    BaoError::Http { .. } => true,
                    BaoError::ApiStatus { status, .. } => is_failover_status(*status),
                    _ => false,
                };
                last_err = Some(err);
                if !should_failover {
                    break;
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| BaoError::MissingAddr {
        target: target.target_name.clone(),
    }))
}

/// Writes a KV v2 secret map using a static token (never uses read-only AppRole fallback).
pub async fn write_single_kv2_path(
    target: &ResolvedOpenBaoTarget,
    path: &str,
    token: &Zeroizing<String>,
    data: &BTreeMap<String, Zeroizing<String>>,
    cas_version: Option<u64>,
    opts: ClientOptions,
) -> Result<(String, Option<u64>), BaoError> {
    let cfg = client_config_from_target(target);
    let client = build_http_client(&cfg, &target.target_name, opts)?;
    let mut last_err: Option<BaoError> = None;

    for addr in &target.addrs {
        match write_kv2_path_inner(
            &client,
            addr,
            target.namespace.as_deref(),
            target.request_id.as_deref(),
            token,
            path,
            data,
            cas_version,
        )
        .await
        {
            Ok(version) => return Ok((addr.clone(), version)),
            Err(err) => {
                let should_failover = match &err {
                    BaoError::Http { .. } => true,
                    BaoError::ApiStatus { status, .. } => is_failover_status(*status),
                    _ => false,
                };
                last_err = Some(err);
                if !should_failover {
                    break;
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| BaoError::MissingAddr {
        target: target.target_name.clone(),
    }))
}

fn active_addr_for_target(
    sessions: &HashMap<SessionKey, ActiveSession>,
    target: &ResolvedOpenBaoTarget,
) -> String {
    let cfg = client_config_from_target(target);
    sessions
        .values()
        .find(|s| s.namespace == cfg.namespace && cfg.addrs.contains(&s.addr))
        .map(|s| s.addr.clone())
        .unwrap_or_else(|| target.addrs.first().cloned().unwrap_or_default())
}

fn client_config_from_target(target: &ResolvedOpenBaoTarget) -> ClientConfigKey {
    ClientConfigKey {
        addrs: target.addrs.clone(),
        namespace: target.namespace.clone(),
        tls_skip_verify: target.tls_skip_verify,
        ca_cert: target.ca_cert.clone(),
        client_cert: target.client_cert.clone(),
        client_key: target.client_key.clone(),
        request_id: target.request_id.clone(),
    }
}

async fn revoke_all_sessions(sessions: &mut HashMap<SessionKey, ActiveSession>) {
    for (_, session) in sessions.drain() {
        if session.token.owned_by_us {
            revoke_self(
                &session.client,
                &session.addr,
                session.namespace.as_deref(),
                session.request_id.as_deref(),
                &session.token.token,
            )
            .await;
        }
    }
}

async fn ensure_session<'a>(
    sessions: &'a mut HashMap<SessionKey, ActiveSession>,
    target: &ResolvedOpenBaoTarget,
    opts: ClientOptions,
) -> Result<(&'a ActiveSession, String), BaoError> {
    let (auth_kind, auth_material, auth_desc) = resolve_auth(target, opts)?;
    let client_cfg = client_config_from_target(target);
    let key = SessionKey {
        client: client_cfg.clone(),
        auth_mount: target.auth_mount.clone(),
        auth_kind,
    };

    if !sessions.contains_key(&key) {
        let client = build_http_client(&client_cfg, &target.target_name, opts)?;
        let (chosen_addr, token) = match auth_material {
            AuthMaterial::AppRole {
                creds,
                unwrap_secret_id,
            } => {
                let mut last_err = None;
                let mut ok = None;
                for addr in &target.addrs {
                    match login_approle(
                        &client,
                        addr,
                        &target.auth_mount,
                        target.namespace.as_deref(),
                        target.request_id.as_deref(),
                        &creds,
                        unwrap_secret_id,
                    )
                    .await
                    {
                        Ok(tok) => {
                            ok = Some((addr.clone(), tok));
                            break;
                        }
                        Err(err) => {
                            let failover = matches!(err, BaoError::Http { .. })
                                || matches!(err, BaoError::ApiStatus { status, .. } if is_failover_status(status));
                            last_err = Some(err);
                            if !failover {
                                break;
                            }
                        }
                    }
                }
                match ok {
                    Some(v) => v,
                    None => {
                        return Err(last_err.unwrap_or_else(|| BaoError::MissingAddr {
                            target: target.target_name.clone(),
                        }));
                    }
                }
            }
            AuthMaterial::Jwt { role, jwt } => {
                let mut last_err = None;
                let mut ok = None;
                for addr in &target.addrs {
                    match login_jwt(
                        &client,
                        addr,
                        &target.auth_mount,
                        target.namespace.as_deref(),
                        target.request_id.as_deref(),
                        &role,
                        &jwt,
                    )
                    .await
                    {
                        Ok(tok) => {
                            ok = Some((addr.clone(), tok));
                            break;
                        }
                        Err(err) => {
                            let failover = matches!(err, BaoError::Http { .. })
                                || matches!(err, BaoError::ApiStatus { status, .. } if is_failover_status(status));
                            last_err = Some(err);
                            if !failover {
                                break;
                            }
                        }
                    }
                }
                match ok {
                    Some(v) => v,
                    None => {
                        return Err(last_err.unwrap_or_else(|| BaoError::MissingAddr {
                            target: target.target_name.clone(),
                        }));
                    }
                }
            }
            AuthMaterial::Userpass { username, password } => {
                let mut last_err = None;
                let mut ok = None;
                for addr in &target.addrs {
                    match password_login(
                        &client,
                        addr,
                        &target.auth_mount,
                        target.namespace.as_deref(),
                        target.request_id.as_deref(),
                        &username,
                        &password,
                    )
                    .await
                    {
                        Ok(tok) => {
                            ok = Some((
                                addr.clone(),
                                SessionToken {
                                    token: tok,
                                    owned_by_us: true,
                                },
                            ));
                            break;
                        }
                        Err(err) => {
                            let failover = matches!(err, BaoError::Http { .. })
                                || matches!(err, BaoError::ApiStatus { status, .. } if is_failover_status(status));
                            last_err = Some(err);
                            if !failover {
                                break;
                            }
                        }
                    }
                }
                match ok {
                    Some(v) => v,
                    None => {
                        return Err(last_err.unwrap_or_else(|| BaoError::MissingAddr {
                            target: target.target_name.clone(),
                        }));
                    }
                }
            }
            AuthMaterial::StaticToken(tok) => (
                target.addrs.first().cloned().unwrap_or_default(),
                SessionToken {
                    token: tok,
                    owned_by_us: false,
                },
            ),
        };
        sessions.insert(
            key.clone(),
            ActiveSession {
                client,
                addr: chosen_addr,
                namespace: target.namespace.clone(),
                request_id: target.request_id.clone(),
                token,
            },
        );
    }

    Ok((&sessions[&key], auth_desc))
}

async fn fetch_target_raw_with_report(
    sessions: &mut HashMap<SessionKey, ActiveSession>,
    target: &ResolvedOpenBaoTarget,
    opts: ClientOptions,
) -> Result<
    (
        BTreeMap<String, Zeroizing<String>>,
        String,
        Vec<PathCheckResult>,
    ),
    BaoError,
> {
    let (session, auth_desc) = ensure_session(sessions, target, opts).await?;

    let mut merged: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut path_reports = Vec::with_capacity(target.paths.len());

    for spec in &target.paths {
        let fetched = read_secret_path(
            &session.client,
            &session.addr,
            session.namespace.as_deref(),
            session.request_id.as_deref(),
            &session.token.token,
            spec,
        )
        .await?;

        match fetched {
            None => {
                path_reports.push(PathCheckResult {
                    path: spec.path.clone(),
                    version: spec.version,
                    optional: spec.optional,
                    skipped: true,
                    keys: Vec::new(),
                });
            }
            Some((part, version)) => {
                let per_path = transform_map(
                    part,
                    spec.only.as_ref(),
                    spec.prefix.as_deref(),
                    &spec.remap,
                    &spec.path,
                )?;
                let keys: Vec<String> = per_path.keys().cloned().collect();
                path_reports.push(PathCheckResult {
                    path: spec.path.clone(),
                    version,
                    optional: spec.optional,
                    skipped: false,
                    keys,
                });
                for (k, v) in per_path {
                    merged.insert(k, v);
                }
            }
        }
    }

    Ok((merged, auth_desc, path_reports))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn base_target(
        addr: String,
        approle: Option<PathBuf>,
        paths: Vec<ResolvedPathSpec>,
    ) -> ResolvedOpenBaoTarget {
        ResolvedOpenBaoTarget {
            target_name: "api".into(),
            is_service: true,
            addrs: vec![addr],
            paths,
            secret_files: Vec::new(),
            approle,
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
            request_id: Some("req-test-1".into()),
            only: None,
            prefix: None,
            remap: BTreeMap::new(),
            required_keys: BTreeSet::new(),
        }
    }

    #[test]
    fn parses_approle_file_and_redacts_debug() {
        let mut dir = env::temp_dir();
        dir.push(format!("docker_bao_approle_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("approle.env");
        fs::write(
            &file,
            "# comment\r\nexport BAO_ROLE_ID=\"role-123\"\r\nBAO_SECRET_ID='sec$456'\r\n",
        )
        .unwrap();

        let creds = parse_approle_file(&file).unwrap();
        fs::remove_dir_all(&dir).ok();

        assert_eq!(creds.role_id.as_str(), "role-123");
        assert_eq!(creds.secret_id.as_str(), "sec$456");

        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("role-123"));
        assert!(!dbg.contains("sec$456"));
    }

    #[derive(Clone)]
    struct MockState {
        calls: Arc<Mutex<Vec<(String, String)>>>,
        fail_path: Option<String>,
        flaky_left: Arc<AtomicUsize>,
    }

    async fn spawn_mock_openbao(
        fail_path: Option<&str>,
        flaky_count: usize,
    ) -> (String, MockState) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let state = MockState {
            calls: Arc::new(Mutex::new(Vec::new())),
            fail_path: fail_path.map(String::from),
            flaky_left: Arc::new(AtomicUsize::new(flaky_count)),
        };
        let srv_state = state.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = srv_state.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();

                    st.calls
                        .lock()
                        .unwrap()
                        .push((method.clone(), path.clone()));

                    let (status, body) = if path == "/v1/secret/data/flaky"
                        && st.flaky_left.load(Ordering::SeqCst) > 0
                    {
                        st.flaky_left.fetch_sub(1, Ordering::SeqCst);
                        (
                            "503 Service Unavailable",
                            r#"{"errors":["sealed temporarily"]}"#,
                        )
                    } else {
                        match (method.as_str(), path.as_str()) {
                            ("POST", "/v1/auth/approle/login") | ("POST", "/v1/auth/jwt/login") => {
                                ("200 OK", r#"{"auth":{"client_token":"hvs.ephemeral-tok"}}"#)
                            }
                            ("POST", "/v1/auth/token/revoke-self") => ("204 No Content", ""),
                            ("GET", p) if st.fail_path.as_deref() == Some(p) => {
                                ("403 Forbidden", r#"{"errors":["permission denied"]}"#)
                            }
                            ("GET", "/v1/secret/data/shared") => (
                                "200 OK",
                                r#"{"data":{"data":{"SHARED":"base","OVERRIDE":"old","NUM":42},"metadata":{"version":2}}}"#,
                            ),
                            ("GET", "/v1/secret/data/flaky") => (
                                "200 OK",
                                r#"{"data":{"data":{"FLAKY_OK":"yes"},"metadata":{"version":1}}}"#,
                            ),
                            ("GET", "/v1/secret/data/app") => (
                                "200 OK",
                                r#"{"data":{"data":{"OVERRIDE":"new","APP_SECRET":"val$1"},"metadata":{"version":5}}}"#,
                            ),
                            ("GET", "/v1/secret/v1-item") => {
                                ("200 OK", r#"{"data":{"LEGACY_KEY":"legacy-val"}}"#)
                            }
                            ("POST", "/v1/secret/data/app") => {
                                ("200 OK", r#"{"data":{"version":6}}"#)
                            }
                            _ => ("404 Not Found", r#"{"errors":["not found"]}"#),
                        }
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        (addr, state)
    }

    #[tokio::test]
    async fn fetches_merges_paths_and_revokes_token() {
        let (addr, state) = spawn_mock_openbao(None, 0).await;

        let mut dir = env::temp_dir();
        dir.push(format!("docker_bao_mock_ok_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let approle = dir.join("approle.env");
        fs::write(&approle, "BAO_ROLE_ID=rid\nBAO_SECRET_ID=sid\n").unwrap();

        let plan = ComposePlan {
            files: vec![dir.join("docker-compose.yml")],
            top_level_interpolation: None,
            services: vec![base_target(
                addr,
                Some(approle),
                vec![
                    ResolvedPathSpec::simple("secret/data/shared"),
                    ResolvedPathSpec::simple("secret/data/app"),
                ],
            )],
        };

        let fetched = fetch_plan_secrets(&plan, None, ClientOptions::default())
            .await
            .unwrap();
        fs::remove_dir_all(&dir).ok();

        assert_eq!(fetched.services.len(), 1);
        let (_, secrets) = &fetched.services[0];
        assert_eq!(secrets["SHARED"].as_str(), "base");
        assert_eq!(secrets["OVERRIDE"].as_str(), "new");
        assert_eq!(secrets["NUM"].as_str(), "42");
        assert_eq!(secrets["APP_SECRET"].as_str(), "val$1");

        let calls = state.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![
                ("POST".into(), "/v1/auth/approle/login".into()),
                ("GET".into(), "/v1/secret/data/shared".into()),
                ("GET".into(), "/v1/secret/data/app".into()),
                ("POST".into(), "/v1/auth/token/revoke-self".into()),
            ]
        );
    }

    #[tokio::test]
    async fn revokes_token_even_when_kv2_fetch_fails() {
        let (addr, state) = spawn_mock_openbao(Some("/v1/secret/data/app"), 0).await;

        let mut dir = env::temp_dir();
        dir.push(format!("docker_bao_mock_err_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let approle = dir.join("approle.env");
        fs::write(&approle, "BAO_ROLE_ID=rid\nBAO_SECRET_ID=sid\n").unwrap();

        let plan = ComposePlan {
            files: vec![dir.join("docker-compose.yml")],
            top_level_interpolation: None,
            services: vec![base_target(
                addr,
                Some(approle),
                vec![
                    ResolvedPathSpec::simple("secret/data/shared"),
                    ResolvedPathSpec::simple("secret/data/app"),
                ],
            )],
        };

        let err = fetch_plan_secrets(&plan, None, ClientOptions::default())
            .await
            .err()
            .unwrap();
        fs::remove_dir_all(&dir).ok();

        assert!(matches!(err, BaoError::ApiStatus { status: 403, .. }));
        let calls = state.calls.lock().unwrap().clone();
        assert_eq!(
            calls.last().unwrap(),
            &("POST".into(), "/v1/auth/token/revoke-self".into())
        );
    }

    #[tokio::test]
    async fn check_plan_reports_keys_without_values_and_revokes_token() {
        let (addr, state) = spawn_mock_openbao(None, 0).await;

        let mut dir = env::temp_dir();
        dir.push(format!("docker_bao_mock_check_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let approle = dir.join("approle.env");
        fs::write(&approle, "BAO_ROLE_ID=rid\nBAO_SECRET_ID=sid\n").unwrap();

        let plan = ComposePlan {
            files: vec![dir.join("docker-compose.yml")],
            top_level_interpolation: None,
            services: vec![base_target(
                addr,
                Some(approle),
                vec![
                    ResolvedPathSpec::simple("secret/data/shared"),
                    ResolvedPathSpec::simple("secret/data/app"),
                ],
            )],
        };

        let reports = check_plan(&plan, ClientOptions::default()).await.unwrap();
        fs::remove_dir_all(&dir).ok();

        assert_eq!(reports.len(), 1);
        let dbg = format!("{reports:?}");
        assert!(!dbg.contains("base"));
        assert!(!dbg.contains("val$1"));
        assert!(!dbg.contains("hvs.ephemeral-tok"));
        assert_eq!(
            reports[0].final_keys,
            vec!["APP_SECRET", "NUM", "OVERRIDE", "SHARED"]
        );

        let calls = state.calls.lock().unwrap().clone();
        assert_eq!(
            calls.last().unwrap(),
            &("POST".into(), "/v1/auth/token/revoke-self".into())
        );
    }

    #[tokio::test]
    async fn retries_503_reads_kv1_skips_optional_404_and_writes_cas() {
        let (addr, state) = spawn_mock_openbao(None, 1).await;

        let mut dir = env::temp_dir();
        dir.push(format!("docker_bao_mock_v2_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let jwt_file = dir.join("ci.jwt");
        fs::write(&jwt_file, "header.payload.sig\n").unwrap();

        let mut target = base_target(
            addr,
            None,
            vec![
                ResolvedPathSpec::simple("secret/data/flaky"),
                ResolvedPathSpec {
                    path: "secret/data/missing".into(),
                    version: None,
                    optional: true,
                    kv_version: 2,
                    only: None,
                    prefix: None,
                    remap: BTreeMap::new(),
                },
                ResolvedPathSpec {
                    path: "secret/v1-item".into(),
                    version: None,
                    optional: false,
                    kv_version: 1,
                    only: None,
                    prefix: None,
                    remap: BTreeMap::new(),
                },
            ],
        );
        target.auth_method = Some("jwt".into());
        target.auth_mount = "jwt".into();
        target.jwt_role = Some("ci".into());
        target.jwt_file = Some(jwt_file);

        let plan = ComposePlan {
            files: vec![dir.join("docker-compose.yml")],
            top_level_interpolation: None,
            services: vec![target.clone()],
        };

        let fetched = fetch_plan_secrets(&plan, None, ClientOptions::default())
            .await
            .unwrap();
        let (_, secrets) = &fetched.services[0];
        assert_eq!(secrets["FLAKY_OK"].as_str(), "yes");
        assert_eq!(secrets["LEGACY_KEY"].as_str(), "legacy-val");

        let tok = Zeroizing::new("hvs.admin-tok".to_string());
        let mut to_write = BTreeMap::new();
        to_write.insert("A".to_string(), Zeroizing::new("1".to_string()));
        let (_, new_ver) = write_single_kv2_path(
            &target,
            "secret/data/app",
            &tok,
            &to_write,
            Some(5),
            ClientOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(new_ver, Some(6));
        fs::remove_dir_all(&dir).ok();

        let calls = state.calls.lock().unwrap().clone();
        assert_eq!(calls[0], ("POST".into(), "/v1/auth/jwt/login".into()));
        assert!(calls.contains(&("POST".into(), "/v1/auth/token/revoke-self".into())));
    }
}
