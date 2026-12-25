use std::path::PathBuf;
use thiserror::Error;

pub fn api_status_hint(status: u16) -> &'static str {
    match status {
        400 => "bad request: check secret path, CAS version, or auth role/mount settings",
        401 => "unauthorized: token is missing, expired, or revoked (try `docker bao login`)",
        403 => "permission denied: check your OpenBao policy/AppRole capabilities or re-login",
        404 => {
            "not found: verify KV v2 path includes /data/ (e.g. secret/data/app) or mark optional: true"
        }
        409 | 412 => {
            "CAS conflict: secret was modified in OpenBao; re-run `docker bao push` or pass --no-cas"
        }
        429 => "rate limited by OpenBao: wait briefly and retry",
        500 => "OpenBao internal error: check OpenBao server logs",
        502 | 504 => "OpenBao upstream gateway error: check your reverse proxy and OpenBao health",
        503 => "OpenBao is sealed or unavailable: check /v1/sys/seal-status and unseal if needed",
        _ => "check OpenBao server logs and request settings",
    }
}

#[derive(Debug, Error)]
pub enum BaoError {
    #[error("failed to read Compose file {path}: {source} (check file path and permissions)")]
    ComposeRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "no Compose file found in {dir} (expected compose.yaml, compose.yml, docker-compose.yaml, or docker-compose.yml); pass -f <file> or --project-directory <dir>"
    )]
    ComposeNotFound { dir: PathBuf },

    #[error("failed to parse Compose file {path}: {source}")]
    ComposeParse {
        path: PathBuf,
        #[source]
        source: serde_yaml_ng::Error,
    },

    #[error("invalid x-openbao configuration in {location}: {message}")]
    InvalidConfig { location: String, message: String },

    #[error(
        "cannot combine user-supplied `-f -` with x-openbao injection on this platform; pass a real file path with -f <file>"
    )]
    StdinConflict,

    #[error("failed to read credential file {path}: {source} (check path and permissions)")]
    CredFileRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "invalid credential file {path}: {message} (expected KEY=VALUE lines with BAO_ROLE_ID and BAO_SECRET_ID)"
    )]
    CredFileParse { path: PathBuf, message: String },

    #[cfg_attr(not(unix), allow(dead_code))]
    #[error("insecure permissions ({mode:04o}) on secret file {path}; run `chmod 600 {path}`")]
    InsecureFilePerms { path: PathBuf, mode: u32 },

    #[error("failed to read env file {path}: {source} (check path and permissions)")]
    EnvFileRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "no OpenBao address found for {target}: pass --addr <URL>, set BAO_ADDR, or run inside a folder with a Compose file containing x-openbao.addr (or pass -f <file>)"
    )]
    MissingAddr { target: String },

    #[error(
        "no OpenBao path found: pass --path <kv2-path>, or run inside a folder with a Compose file containing x-openbao.path (or pass -f <file>)"
    )]
    MissingPath,

    #[error(
        "no OpenBao auth found for {target}: set x-openbao.approle, jwt_file/BAO_JWT, BAO_ROLE_ID/BAO_SECRET_ID, x-openbao.token_file, BAO_TOKEN, or run `docker bao login` (with use_keyring: true)"
    )]
    MissingAuth { target: String },

    #[error(
        "missing required key(s) for {target}: {} (add them in OpenBao or run `docker bao push --prompt-missing <example>`)",
        keys.join(", ")
    )]
    MissingRequiredKeys { target: String, keys: Vec<String> },

    #[error(
        "tls_skip_verify is forbidden by DOCKER_BAO_FORBID_INSECURE for {target}: configure a valid cert or ca_cert, or unset DOCKER_BAO_FORBID_INSECURE"
    )]
    InsecureTlsForbidden { target: String },

    #[error(
        "OpenBao HTTP request failed for {context}: {source} (check --addr, network/VPN connectivity, and TLS/ca_cert settings)"
    )]
    Http {
        context: String,
        #[source]
        source: reqwest::Error,
    },

    #[error("OpenBao API error ({status}) at {endpoint}: {}", api_status_hint(*status))]
    ApiStatus { status: u16, endpoint: String },

    #[error("OpenBao response at {endpoint} was malformed: {message}")]
    ApiMalformed { endpoint: String, message: String },

    #[error("failed to load CA certificate {path}: {message} (expected readable PEM file)")]
    CaCert { path: PathBuf, message: String },

    #[error(
        "failed to load mTLS client identity ({cert} / {key}): {message} (expected readable PEM cert and private key)"
    )]
    ClientIdentity {
        cert: PathBuf,
        key: PathBuf,
        message: String,
    },

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("failed to execute docker compose: {0} (verify `docker` is installed and on PATH)")]
    DockerExec(#[from] std::io::Error),

    #[error("aborted: {0}")]
    Aborted(String),
}
