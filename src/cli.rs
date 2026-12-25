use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::path::PathBuf;

pub const PLUGIN_NAME: &str = "bao";

#[derive(Debug, Serialize)]
pub struct PluginMetadata {
    #[serde(rename = "SchemaVersion")]
    pub schema_version: &'static str,
    #[serde(rename = "Vendor")]
    pub vendor: &'static str,
    #[serde(rename = "Version")]
    pub version: &'static str,
    #[serde(rename = "ShortDescription")]
    pub short_description: &'static str,
    #[serde(rename = "URL")]
    pub url: &'static str,
}

impl Default for PluginMetadata {
    fn default() -> Self {
        Self {
            schema_version: "0.1.0",
            vendor: "Aserith",
            version: env!("CARGO_PKG_VERSION"),
            short_description: "Inject OpenBao secrets into Docker Compose in memory",
            url: "https://github.com/aserithhq/docker-bao",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum InvocationMode {
    Metadata,
    Run {
        docker_global_flags: Vec<String>,
        cli_args: Vec<String>,
    },
}

/// Docker global flags that consume the next argument as a value.
const DOCKER_VALUE_FLAGS: &[&str] = &[
    "--config",
    "--context",
    "-c",
    "-H",
    "--host",
    "-l",
    "--log-level",
    "--tlscacert",
    "--tlscert",
    "--tlskey",
];

/// Docker global boolean flags.
const DOCKER_BOOL_FLAGS: &[&str] = &["-D", "--debug", "--tls", "--tlsverify"];

/// Inspects raw argv (including argv[0]) to distinguish Docker's
/// `docker-cli-plugin-metadata` query, `docker [global] bao ...`, and
/// standalone `docker-bao ...` invocations.
pub fn classify_invocation(args: &[String]) -> InvocationMode {
    if args.get(1).map(String::as_str) == Some("docker-cli-plugin-metadata") {
        return InvocationMode::Metadata;
    }

    let rest = args.get(1..).unwrap_or(&[]);
    let mut i = 0;
    let mut docker_global_flags = Vec::new();

    while i < rest.len() {
        let arg = &rest[i];
        if arg == PLUGIN_NAME {
            let mut cli_args = Vec::with_capacity(rest.len() - i);
            if let Some(bin) = args.first() {
                cli_args.push(bin.clone());
            } else {
                cli_args.push("docker-bao".to_string());
            }
            cli_args.extend_from_slice(&rest[i + 1..]);
            return InvocationMode::Run {
                docker_global_flags,
                cli_args,
            };
        }

        if DOCKER_BOOL_FLAGS.contains(&arg.as_str()) {
            docker_global_flags.push(arg.clone());
            i += 1;
            continue;
        }

        if DOCKER_VALUE_FLAGS.contains(&arg.as_str()) {
            docker_global_flags.push(arg.clone());
            if let Some(val) = rest.get(i + 1) {
                docker_global_flags.push(val.clone());
                i += 2;
                continue;
            }
            break;
        }

        if DOCKER_VALUE_FLAGS
            .iter()
            .any(|flag| arg.starts_with(&format!("{flag}=")))
        {
            docker_global_flags.push(arg.clone());
            i += 1;
            continue;
        }

        // Not a Docker global flag before `bao`: treat as standalone invocation.
        break;
    }

    let mut cli_args = Vec::with_capacity(args.len().max(1));
    if let Some(bin) = args.first() {
        cli_args.push(bin.clone());
    } else {
        cli_args.push("docker-bao".to_string());
    }
    cli_args.extend_from_slice(rest);

    InvocationMode::Run {
        docker_global_flags: Vec::new(),
        cli_args,
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "docker bao",
    bin_name = "docker bao",
    version,
    about = "Inject OpenBao secrets into Docker Compose in memory (zero .env files on disk)",
    propagate_version = false
)]
pub struct Cli {
    #[command(flatten)]
    pub compose: ComposeGlobalArgs,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Args, Default)]
pub struct ComposeGlobalArgs {
    /// Compose configuration file(s)
    #[arg(short = 'f', long = "file", value_name = "FILE", global = false)]
    pub files: Vec<PathBuf>,

    /// Specify an alternate project name
    #[arg(
        short = 'p',
        long = "project-name",
        value_name = "NAME",
        env = "COMPOSE_PROJECT_NAME"
    )]
    pub project_name: Option<String>,

    /// Specify an alternate working directory
    #[arg(long = "project-directory", value_name = "PATH")]
    pub project_directory: Option<PathBuf>,

    /// Specify a profile to enable
    #[arg(long = "profile", value_name = "NAME")]
    pub profiles: Vec<String>,

    /// Specify an alternate environment file
    #[arg(long = "env-file", value_name = "PATH")]
    pub env_files: Vec<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print docker-bao version
    Version,

    /// Sign in to OpenBao (OIDC browser, userpass, or LDAP) and store token in OS keyring
    Login(LoginCommand),

    /// Remove stored OpenBao token from OS keyring (optionally revoking it first)
    Logout(LogoutCommand),

    /// Validate x-openbao config, auth, required keys, and key names (never prints values)
    Check(CheckCommand),

    /// Compare a local .env or .env.example against OpenBao (never prints values)
    Diff(DiffCommand),

    /// One-way sync from a local .env (or prompted missing keys) into OpenBao KV v2
    Push(PushCommand),

    /// Render the resolved Compose config (`--mask` is enabled by default)
    Config(ConfigCommand),

    /// Create and start containers with OpenBao secrets injected in memory
    Up(PassthroughArgs),

    /// Create service containers with OpenBao secrets injected in memory
    Create(PassthroughArgs),

    /// Run a one-off command on a service with OpenBao secrets injected in memory
    Run(PassthroughArgs),

    /// Execute a command in a running container (`docker bao exec <service> -- <cmd>`)
    Exec(PassthroughArgs),

    /// Restart service containers
    Restart(PassthroughArgs),

    /// Forward any other `docker compose` subcommand
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Debug, Args)]
pub struct LoginCommand {
    /// Auth method: oidc, userpass, or ldap
    #[arg(long = "method", default_value = "oidc")]
    pub method: String,

    /// OpenBao server URL (defaults to BAO_ADDR / VAULT_ADDR or Compose x-openbao)
    #[arg(long = "addr", value_name = "URL")]
    pub addr: Option<String>,

    /// Auth mount path (defaults to method name)
    #[arg(long = "mount", value_name = "MOUNT")]
    pub mount: Option<String>,

    /// Role name for OIDC login
    #[arg(long = "role", value_name = "ROLE")]
    pub role: Option<String>,

    /// Username for userpass/ldap login
    #[arg(long = "username", value_name = "USER")]
    pub username: Option<String>,

    /// Optional X-Vault-Namespace header
    #[arg(long = "namespace", value_name = "NS")]
    pub namespace: Option<String>,

    /// Localhost callback port for OIDC login (must match allowed_redirect_uris)
    #[arg(long = "listen-port", default_value_t = 8250)]
    pub listen_port: u16,

    /// Do not attempt to auto-open a browser window for OIDC
    #[arg(long = "no-open")]
    pub no_open: bool,

    /// Do not store the minted token in the OS keyring
    #[arg(long = "no-keyring")]
    pub no_keyring: bool,

    /// Print the minted token to stdout
    #[arg(long = "print-token")]
    pub print_token: bool,
}

#[derive(Debug, Args)]
pub struct LogoutCommand {
    /// OpenBao server URL (defaults to BAO_ADDR / VAULT_ADDR or Compose x-openbao)
    #[arg(long = "addr", value_name = "URL")]
    pub addr: Option<String>,

    /// Optional X-Vault-Namespace header
    #[arg(long = "namespace", value_name = "NS")]
    pub namespace: Option<String>,

    /// Revoke the token on OpenBao before deleting it from the OS keyring
    #[arg(long = "revoke")]
    pub revoke: bool,
}

#[derive(Debug, Args, Default)]
pub struct CheckCommand {
    /// Verify every key listed in this .env.example exists in OpenBao (exits 2 if missing)
    #[arg(long = "env-example", value_name = "FILE")]
    pub env_example: Option<PathBuf>,

    /// Optional service name to scope --env-example checks
    #[arg(long = "service", value_name = "NAME")]
    pub service: Option<String>,

    /// Emit machine-readable JSON output (key names only, never values)
    #[arg(long = "json")]
    pub json: bool,

    /// Fail if credential/key files have group or world permission bits on Unix
    #[arg(long = "strict-perms")]
    pub strict_perms: bool,
}

#[derive(Debug, Args)]
pub struct DiffCommand {
    /// Local .env or .env.example file to compare against OpenBao
    pub file: PathBuf,

    /// Target service from Compose x-openbao (defaults to first service if omitted)
    #[arg(long = "service", value_name = "NAME")]
    pub service: Option<String>,

    /// Explicit OpenBao KV v2 path (overrides Compose x-openbao)
    #[arg(long = "path", value_name = "PATH")]
    pub path: Option<String>,

    /// Explicit OpenBao server URL (comma-separated for HA failover)
    #[arg(long = "addr", value_name = "URL")]
    pub addr: Option<String>,

    /// Explicit AppRole credential file
    #[arg(long = "approle", value_name = "FILE")]
    pub approle: Option<PathBuf>,

    /// Explicit token file
    #[arg(long = "token-file", value_name = "FILE")]
    pub token_file: Option<PathBuf>,

    /// Optional X-Vault-Namespace header
    #[arg(long = "namespace", value_name = "NS")]
    pub namespace: Option<String>,

    /// Compare key names only (recommended for .env.example)
    #[arg(long = "keys-only")]
    pub keys_only: bool,

    /// Skip key names (repeatable or comma-separated)
    #[arg(long = "skip", value_name = "KEYS")]
    pub skip: Vec<String>,

    /// Exit with code 2 when keys are missing in OpenBao (or values differ unless --keys-only)
    #[arg(long = "strict")]
    pub strict: bool,

    /// Emit machine-readable JSON output (never includes secret values)
    #[arg(long = "json")]
    pub json: bool,

    /// Fail if credential/key files have group or world permission bits on Unix
    #[arg(long = "strict-perms")]
    pub strict_perms: bool,
}

#[derive(Debug, Args)]
pub struct PushCommand {
    /// Local .env file to sync into OpenBao KV v2 (optional when --prompt-missing is set)
    pub file: Option<PathBuf>,

    /// Target service from Compose x-openbao (defaults to first service if omitted)
    #[arg(long = "service", value_name = "NAME")]
    pub service: Option<String>,

    /// Explicit OpenBao KV v2 path (overrides Compose x-openbao)
    #[arg(long = "path", value_name = "PATH")]
    pub path: Option<String>,

    /// Explicit OpenBao server URL (comma-separated for HA failover)
    #[arg(long = "addr", value_name = "URL")]
    pub addr: Option<String>,

    /// Explicit admin token file (never falls back to read-only AppRole)
    #[arg(long = "token-file", value_name = "FILE")]
    pub token_file: Option<PathBuf>,

    /// Optional X-Vault-Namespace header
    #[arg(long = "namespace", value_name = "NS")]
    pub namespace: Option<String>,

    /// Skip key names (repeatable or comma-separated)
    #[arg(long = "skip", value_name = "KEYS")]
    pub skip: Vec<String>,

    /// Remove keys from OpenBao that are absent from the local file
    #[arg(long = "prune")]
    pub prune: bool,

    /// Preview key changes without writing to OpenBao
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Skip confirmation prompt
    #[arg(short = 'y', long = "yes")]
    pub yes: bool,

    /// Disable KV v2 Check-And-Set (CAS) conflict protection
    #[arg(long = "no-cas")]
    pub no_cas: bool,

    /// Read keys from this .env.example and prompt hidden for any missing in OpenBao
    #[arg(long = "prompt-missing", value_name = "FILE")]
    pub prompt_missing: Option<PathBuf>,

    /// Fail if token/key files have group or world permission bits on Unix
    #[arg(long = "strict-perms")]
    pub strict_perms: bool,
}

#[derive(Debug, Args)]
pub struct ConfigCommand {
    /// Mask injected OpenBao secret values as ******** (default)
    #[arg(long = "mask", overrides_with = "reveal")]
    pub mask: bool,

    /// Reveal actual OpenBao secret values in `config` output
    #[arg(long = "reveal", overrides_with = "mask")]
    pub reveal: bool,

    /// Additional flags passed through to `docker compose config`
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

impl ConfigCommand {
    pub fn should_mask(&self) -> bool {
        !self.reveal
    }
}

#[derive(Debug, Args)]
pub struct PassthroughArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// Normalizes `docker bao exec <service> -- <cmd>` by removing the `--` separator
/// immediately following `<service>` so `docker compose exec` does not treat `--`
/// as the command binary name.
pub fn normalize_exec_args(args: &[String]) -> Vec<String> {
    const EXEC_VALUE_FLAGS: &[&str] =
        &["-e", "--env", "--index", "-u", "--user", "-w", "--workdir"];
    const EXEC_BOOL_FLAGS: &[&str] = &[
        "-d",
        "--detach",
        "--dry-run",
        "-T",
        "--no-tty",
        "--privileged",
    ];

    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    let mut seen_service = false;
    let mut just_saw_service = false;

    while i < args.len() {
        let arg = &args[i];
        if !seen_service {
            if arg == "--" {
                out.push(arg.clone());
                i += 1;
                if let Some(svc) = args.get(i) {
                    out.push(svc.clone());
                    seen_service = true;
                    just_saw_service = true;
                    i += 1;
                }
                continue;
            }
            if EXEC_BOOL_FLAGS.contains(&arg.as_str()) {
                out.push(arg.clone());
                i += 1;
                continue;
            }
            if EXEC_VALUE_FLAGS.contains(&arg.as_str()) {
                out.push(arg.clone());
                if let Some(val) = args.get(i + 1) {
                    out.push(val.clone());
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if EXEC_VALUE_FLAGS
                .iter()
                .any(|f| arg.starts_with(&format!("{f}=")))
            {
                out.push(arg.clone());
                i += 1;
                continue;
            }
            if arg.starts_with('-') {
                out.push(arg.clone());
                i += 1;
                continue;
            }
            // First positional arg is SERVICE.
            out.push(arg.clone());
            seen_service = true;
            just_saw_service = true;
            i += 1;
            continue;
        }

        if just_saw_service && arg == "--" {
            just_saw_service = false;
            i += 1;
            continue;
        }
        just_saw_service = false;
        out.push(arg.clone());
        i += 1;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_metadata_invocation() {
        let args = vec![
            "docker-bao".to_string(),
            "docker-cli-plugin-metadata".to_string(),
        ];
        assert_eq!(classify_invocation(&args), InvocationMode::Metadata);
    }

    #[test]
    fn classifies_docker_plugin_invocation_with_global_flags() {
        let args = vec![
            "/home/user/.docker/cli-plugins/docker-bao".to_string(),
            "--context".to_string(),
            "prod".to_string(),
            "-D".to_string(),
            "bao".to_string(),
            "up".to_string(),
            "-d".to_string(),
        ];
        assert_eq!(
            classify_invocation(&args),
            InvocationMode::Run {
                docker_global_flags: vec![
                    "--context".to_string(),
                    "prod".to_string(),
                    "-D".to_string()
                ],
                cli_args: vec![
                    "/home/user/.docker/cli-plugins/docker-bao".to_string(),
                    "up".to_string(),
                    "-d".to_string()
                ],
            }
        );
    }

    #[test]
    fn classifies_standalone_invocation() {
        let args = vec![
            "docker-bao".to_string(),
            "-f".to_string(),
            "compose.yml".to_string(),
            "check".to_string(),
        ];
        assert_eq!(
            classify_invocation(&args),
            InvocationMode::Run {
                docker_global_flags: vec![],
                cli_args: args,
            }
        );
    }

    #[test]
    fn parses_diff_and_push_commands() {
        let diff = Cli::try_parse_from([
            "docker bao",
            "diff",
            ".env.example",
            "--path",
            "secret/data/app",
            "--keys-only",
            "--strict",
            "--skip",
            "A,B",
        ])
        .unwrap();
        match diff.command {
            Command::Diff(d) => {
                assert_eq!(d.file, PathBuf::from(".env.example"));
                assert_eq!(d.path.as_deref(), Some("secret/data/app"));
                assert!(d.keys_only);
                assert!(d.strict);
                assert_eq!(d.skip, vec!["A,B"]);
            }
            _ => panic!("expected diff"),
        }

        let push = Cli::try_parse_from([
            "docker bao",
            "push",
            "--prompt-missing",
            ".env.example",
            "--path",
            "secret/data/app",
            "--dry-run",
        ])
        .unwrap();
        match push.command {
            Command::Push(p) => {
                assert!(p.file.is_none());
                assert_eq!(p.prompt_missing, Some(PathBuf::from(".env.example")));
                assert!(p.dry_run);
                assert!(!p.prune);
            }
            _ => panic!("expected push"),
        }
    }

    #[test]
    fn parses_config_mask_default_and_reveal() {
        let cli_default = Cli::try_parse_from(["docker bao", "config", "--services"]).unwrap();
        match cli_default.command {
            Command::Config(c) => {
                assert!(c.should_mask());
                assert_eq!(c.args, vec!["--services"]);
            }
            _ => panic!("expected config"),
        }

        let cli_reveal = Cli::try_parse_from(["docker bao", "config", "--reveal"]).unwrap();
        match cli_reveal.command {
            Command::Config(c) => assert!(!c.should_mask()),
            _ => panic!("expected config"),
        }
    }

    #[test]
    fn normalizes_exec_separator_after_service() {
        let input: Vec<String> = ["-T", "-u", "root", "api", "--", "sh", "-c", "env"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            normalize_exec_args(&input),
            vec!["-T", "-u", "root", "api", "sh", "-c", "env"]
        );

        let no_sep: Vec<String> = ["api", "ls", "--", "-la"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(normalize_exec_args(&no_sep), vec!["api", "ls", "--", "-la"]);
    }

    #[test]
    fn metadata_serializes_docker_plugin_fields() {
        let json = serde_json::to_string(&PluginMetadata::default()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["SchemaVersion"], "0.1.0");
        assert_eq!(parsed["Vendor"], "Aserith");
        assert!(!parsed["Version"].as_str().unwrap().is_empty());
        assert!(!parsed["ShortDescription"].as_str().unwrap().is_empty());
    }
}
