mod auth_interactive;
mod cli;
mod compose;
mod dotenv;
mod error;
mod keyring;
mod openbao;
mod runner;
mod secrets_fs;

use auth_interactive::{OidcLoginOptions, oidc_browser_login, password_login};
use clap::Parser;
use cli::{
    CheckCommand, Cli, Command, DiffCommand, InvocationMode, LoginCommand, LogoutCommand,
    PluginMetadata, PushCommand, classify_invocation, normalize_exec_args,
};
use compose::{
    ComposePlan, ResolvedOpenBaoTarget, ResolvedPathSpec, build_override_payload,
    load_compose_plan, normalize_addrs, normalize_kv_path, resolve_compose_files,
};
use dotenv::{SecretDiff, compute_diff, parse_dotenv_file, parse_skip_list};
use error::BaoError;
use openbao::{
    ClientOptions, build_http_client_for_target, check_file_permissions, check_plan,
    fetch_plan_secrets, fetch_single_path, revoke_token_once, write_single_kv2_path,
};
use runner::{ComposeInvocation, run_docker_compose};
use secrets_fs::{
    ShmGuard, cleanup_project_shm, group_mounts_by_service, project_shm_dir, shm_base_dir,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use zeroize::Zeroizing;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();

    match classify_invocation(&raw_args) {
        InvocationMode::Metadata => {
            let meta = PluginMetadata::default();
            match serde_json::to_string(&meta) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("docker-bao: failed to serialize plugin metadata: {e}");
                    ExitCode::from(1)
                }
            }
        }
        InvocationMode::Run {
            docker_global_flags,
            cli_args,
        } => {
            let cli = match Cli::try_parse_from(&cli_args) {
                Ok(c) => c,
                Err(e) => {
                    let code = if e.use_stderr() { 1 } else { 0 };
                    let _ = e.print();
                    return ExitCode::from(code);
                }
            };

            match execute(docker_global_flags, cli).await {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("docker-bao: {err}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

async fn execute(docker_global_flags: Vec<String>, cli: Cli) -> Result<ExitCode, BaoError> {
    match cli.command {
        Command::Version => {
            println!("docker-bao {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Command::Login(cmd) => run_login(&cli.compose, cmd).await,
        Command::Logout(cmd) => run_logout(&cli.compose, cmd).await,
        Command::Diff(cmd) => run_diff(&cli.compose, cmd).await,
        Command::Push(cmd) => run_push(&cli.compose, cmd).await,
        Command::Check(cmd) => run_check(&cli.compose, cmd).await,
        other => {
            let (files, explicit_files) = resolve_compose_files(
                &cli.compose.files,
                cli.compose.project_directory.as_deref(),
            )?;
            let plan = load_compose_plan(&files)?;
            let opts = ClientOptions::from_env_and_flag(false);

            match other {
                Command::Config(cfg) => {
                    let mask = cfg.should_mask();
                    run_with_secrets(
                        &docker_global_flags,
                        &cli.compose,
                        &plan,
                        explicit_files || plan.has_any_targets(),
                        "config",
                        &cfg.args,
                        true,
                        mask,
                        opts,
                    )
                    .await
                }
                Command::Up(p) => {
                    run_with_secrets(
                        &docker_global_flags,
                        &cli.compose,
                        &plan,
                        explicit_files || plan.has_any_targets(),
                        "up",
                        &p.args,
                        true,
                        false,
                        opts,
                    )
                    .await
                }
                Command::Create(p) => {
                    run_with_secrets(
                        &docker_global_flags,
                        &cli.compose,
                        &plan,
                        explicit_files || plan.has_any_targets(),
                        "create",
                        &p.args,
                        true,
                        false,
                        opts,
                    )
                    .await
                }
                Command::Run(p) => {
                    run_with_secrets(
                        &docker_global_flags,
                        &cli.compose,
                        &plan,
                        explicit_files || plan.has_any_targets(),
                        "run",
                        &p.args,
                        true,
                        false,
                        opts,
                    )
                    .await
                }
                Command::Exec(p) => {
                    let normalized = normalize_exec_args(&p.args);
                    run_with_secrets(
                        &docker_global_flags,
                        &cli.compose,
                        &plan,
                        explicit_files,
                        "exec",
                        &normalized,
                        false,
                        false,
                        opts,
                    )
                    .await
                }
                Command::Restart(p) => {
                    run_with_secrets(
                        &docker_global_flags,
                        &cli.compose,
                        &plan,
                        explicit_files,
                        "restart",
                        &p.args,
                        false,
                        false,
                        opts,
                    )
                    .await
                }
                Command::External(mut ext) => {
                    if ext.is_empty() {
                        return Ok(ExitCode::from(1));
                    }
                    let subcmd = ext.remove(0);
                    let code = run_with_secrets(
                        &docker_global_flags,
                        &cli.compose,
                        &plan,
                        explicit_files,
                        &subcmd,
                        &ext,
                        false,
                        false,
                        opts,
                    )
                    .await?;
                    if subcmd == "down" && code == ExitCode::SUCCESS {
                        cleanup_project_shm(&derive_project_key(&cli.compose, &plan));
                    }
                    Ok(code)
                }
                Command::Version
                | Command::Login(_)
                | Command::Logout(_)
                | Command::Check(_)
                | Command::Diff(_)
                | Command::Push(_) => {
                    unreachable!()
                }
            }
        }
    }
}

async fn run_check(
    compose_globals: &cli::ComposeGlobalArgs,
    cmd: CheckCommand,
) -> Result<ExitCode, BaoError> {
    let (files, _) = resolve_compose_files(
        &compose_globals.files,
        compose_globals.project_directory.as_deref(),
    )?;
    let plan = load_compose_plan(&files)?;
    let opts = ClientOptions::from_env_and_flag(cmd.strict_perms);

    if !plan.has_any_targets() {
        if cmd.json {
            println!("[]");
        } else {
            println!(
                "No x-openbao configuration found in {}.",
                files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    let reports = check_plan(&plan, opts).await?;

    let mut missing_example: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(example_path) = &cmd.env_example {
        let example_map = parse_dotenv_file(example_path)?;
        let required: BTreeSet<String> = example_map.into_keys().collect();
        for r in reports.iter().filter(|r| r.is_service) {
            if let Some(only_svc) = &cmd.service
                && &r.target_name != only_svc
            {
                continue;
            }
            let present: BTreeSet<String> = r.final_keys.iter().cloned().collect();
            let missing: Vec<String> = required
                .iter()
                .filter(|k| !present.contains(*k))
                .cloned()
                .collect();
            if !missing.is_empty() {
                missing_example.push((r.target_name.clone(), missing));
            }
        }
    }

    if cmd.json {
        let payload = serde_json::json!({
            "targets": reports,
            "missing_from_example": missing_example
                .iter()
                .map(|(svc, keys)| serde_json::json!({"service": svc, "keys": keys}))
                .collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        for r in &reports {
            let kind = if r.is_service { "service" } else { "top-level" };
            println!(
                "[ok] {kind} `{}` -> {} ({})",
                r.target_name, r.addr, r.auth_description
            );
            for p in &r.paths {
                let ver = p.version.map(|v| format!(" v{v}")).unwrap_or_default();
                let suffix = if p.skipped {
                    " (optional, skipped)"
                } else {
                    ""
                };
                println!("  path `{}`{ver}: {} keys{suffix}", p.path, p.keys.len());
            }
            if r.final_keys.is_empty() {
                println!("  resolved keys (0): <none>");
            } else {
                println!(
                    "  resolved keys ({}): {}",
                    r.final_keys.len(),
                    r.final_keys.join(", ")
                );
            }
        }
        for (svc, keys) in &missing_example {
            eprintln!(
                "[missing] service `{svc}` missing key(s) from env example: {}",
                keys.join(", ")
            );
        }
        if missing_example.is_empty() {
            println!(
                "OpenBao check passed (short-lived tokens revoked; no secret values printed)."
            );
        }
    }

    if !missing_example.is_empty() {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

struct TargetSelection {
    target: ResolvedOpenBaoTarget,
    path_spec: ResolvedPathSpec,
}

fn resolve_cli_addr(
    compose_globals: &cli::ComposeGlobalArgs,
    explicit_addr: Option<&str>,
) -> Result<Vec<String>, BaoError> {
    if let Some(a) = explicit_addr {
        return normalize_addrs(a.split(',').map(String::from).collect(), "--addr");
    }
    if let Ok(env_a) = env::var("BAO_ADDR").or_else(|_| env::var("VAULT_ADDR")) {
        return normalize_addrs(env_a.split(',').map(String::from).collect(), "BAO_ADDR");
    }
    if let Ok((files, _)) = resolve_compose_files(
        &compose_globals.files,
        compose_globals.project_directory.as_deref(),
    ) && let Ok(plan) = load_compose_plan(&files)
        && let Some(first) = plan
            .services
            .first()
            .or(plan.top_level_interpolation.as_ref())
    {
        return Ok(first.addrs.clone());
    }
    Err(BaoError::MissingAddr {
        target: "cli".to_string(),
    })
}

fn minimal_cli_target(addrs: Vec<String>, namespace: Option<String>) -> ResolvedOpenBaoTarget {
    ResolvedOpenBaoTarget {
        target_name: "cli".to_string(),
        is_service: false,
        addrs,
        paths: Vec::new(),
        secret_files: Vec::new(),
        approle: None,
        token_file: None,
        auth_mount: "approle".to_string(),
        auth_method: None,
        jwt_role: None,
        jwt_file: None,
        jwt_env: None,
        username: None,
        password_env: None,
        use_keyring: false,
        wrap_token: false,
        namespace,
        tls_skip_verify: false,
        ca_cert: None,
        client_cert: None,
        client_key: None,
        request_id: env::var("DOCKER_BAO_REQUEST_ID")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        only: None,
        prefix: None,
        remap: BTreeMap::new(),
        required_keys: BTreeSet::new(),
    }
}

async fn run_login(
    compose_globals: &cli::ComposeGlobalArgs,
    cmd: LoginCommand,
) -> Result<ExitCode, BaoError> {
    let method = cmd.method.trim().to_ascii_lowercase();
    let mount = cmd.mount.unwrap_or_else(|| method.clone());
    let addrs = resolve_cli_addr(compose_globals, cmd.addr.as_deref())?;
    let addr = addrs[0].clone();
    let target = minimal_cli_target(addrs, cmd.namespace.clone());
    let client = build_http_client_for_target(&target, ClientOptions::default())?;

    let token = match method.as_str() {
        "oidc" => {
            let role = cmd.role.as_deref().unwrap_or("admin");
            oidc_browser_login(OidcLoginOptions {
                client: &client,
                addr: &addr,
                auth_mount: &mount,
                role,
                namespace: cmd.namespace.as_deref(),
                request_id: target.request_id.as_deref(),
                listen_port: cmd.listen_port,
                no_open: cmd.no_open,
            })
            .await?
        }
        "userpass" | "ldap" => {
            let username = match cmd.username {
                Some(u) if !u.trim().is_empty() => u,
                _ => {
                    eprint!("Username: ");
                    io::stderr().flush()?;
                    let mut buf = String::new();
                    io::stdin().lock().read_line(&mut buf)?;
                    let trimmed = buf.trim().to_string();
                    if trimmed.is_empty() {
                        return Err(BaoError::Aborted("empty username".into()));
                    }
                    trimmed
                }
            };
            let password = match env::var("BAO_PASSWORD").ok().filter(|s| !s.is_empty()) {
                Some(p) => Zeroizing::new(p),
                None => prompt_secret("Password (hidden): ")?,
            };
            password_login(
                &client,
                &addr,
                &mount,
                cmd.namespace.as_deref(),
                target.request_id.as_deref(),
                &username,
                &password,
            )
            .await?
        }
        other => {
            return Err(BaoError::InvalidConfig {
                location: "login".into(),
                message: format!(
                    "unsupported login method `{other}` (expected oidc, userpass, or ldap)"
                ),
            });
        }
    };

    if !cmd.no_keyring {
        keyring::store_token(&addr, cmd.namespace.as_deref(), token.as_str())?;
        eprintln!("Stored OpenBao token in OS keyring for {addr}.");
    }

    if cmd.print_token {
        println!("{}", token.as_str());
    } else if cmd.no_keyring {
        eprintln!("Login succeeded (pass --print-token to emit token or omit --no-keyring).");
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_logout(
    compose_globals: &cli::ComposeGlobalArgs,
    cmd: LogoutCommand,
) -> Result<ExitCode, BaoError> {
    let addrs = resolve_cli_addr(compose_globals, cmd.addr.as_deref())?;
    let addr = addrs[0].clone();
    if cmd.revoke
        && let Some(tok) = keyring::get_token(&addr, cmd.namespace.as_deref())?
    {
        let target = minimal_cli_target(addrs, cmd.namespace.clone());
        revoke_token_once(&target, &tok, ClientOptions::default()).await;
        eprintln!("Revoked OpenBao token for {addr}.");
    }
    let removed = keyring::delete_token(&addr, cmd.namespace.as_deref())?;
    if removed {
        eprintln!("Removed OpenBao token from OS keyring for {addr}.");
    } else {
        eprintln!("No stored token found in OS keyring for {addr}.");
    }
    Ok(ExitCode::SUCCESS)
}

fn derive_project_key(compose_globals: &cli::ComposeGlobalArgs, plan: &ComposePlan) -> String {
    if let Some(p) = &compose_globals.project_name
        && !p.trim().is_empty()
    {
        return p.trim().to_string();
    }
    if let Some(first) = plan.files.first()
        && let Some(parent) = first.parent()
        && let Some(name) = parent.file_name().and_then(|s| s.to_str())
        && !name.is_empty()
    {
        return name.to_string();
    }
    "default".to_string()
}

fn select_target(
    compose_globals: &cli::ComposeGlobalArgs,
    service: Option<&str>,
    explicit_path: Option<&str>,
    explicit_addr: Option<&str>,
    explicit_approle: Option<&PathBuf>,
    explicit_token_file: Option<&PathBuf>,
    explicit_namespace: Option<&str>,
) -> Result<TargetSelection, BaoError> {
    if let Some(raw_path) = explicit_path {
        let normalized_path = normalize_kv_path(raw_path);
        if normalized_path.is_empty() {
            return Err(BaoError::MissingPath);
        }
        let addrs = if let Some(a) = explicit_addr {
            normalize_addrs(a.split(',').map(String::from).collect(), "--addr")?
        } else if let Ok(env_a) = env::var("BAO_ADDR").or_else(|_| env::var("VAULT_ADDR")) {
            normalize_addrs(env_a.split(',').map(String::from).collect(), "BAO_ADDR")?
        } else if let Ok((files, _)) = resolve_compose_files(
            &compose_globals.files,
            compose_globals.project_directory.as_deref(),
        ) && let Ok(plan) = load_compose_plan(&files)
            && let Some(first) = plan
                .services
                .first()
                .or(plan.top_level_interpolation.as_ref())
        {
            first.addrs.clone()
        } else {
            return Err(BaoError::MissingAddr {
                target: normalized_path,
            });
        };

        let path_spec = ResolvedPathSpec {
            path: normalized_path,
            version: None,
            optional: false,
            kv_version: 2,
            only: None,
            prefix: None,
            remap: BTreeMap::new(),
        };
        let target = ResolvedOpenBaoTarget {
            target_name: "cli".to_string(),
            is_service: false,
            addrs,
            paths: vec![path_spec.clone()],
            secret_files: Vec::new(),
            approle: explicit_approle.cloned(),
            token_file: explicit_token_file.cloned(),
            auth_mount: "approle".to_string(),
            auth_method: None,
            jwt_role: None,
            jwt_file: None,
            jwt_env: None,
            username: None,
            password_env: None,
            use_keyring: false,
            wrap_token: false,
            namespace: explicit_namespace.map(String::from),
            tls_skip_verify: false,
            ca_cert: None,
            client_cert: None,
            client_key: None,
            request_id: env::var("DOCKER_BAO_REQUEST_ID")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            only: None,
            prefix: None,
            remap: BTreeMap::new(),
            required_keys: BTreeSet::new(),
        };
        return Ok(TargetSelection { target, path_spec });
    }

    let (files, _) = resolve_compose_files(
        &compose_globals.files,
        compose_globals.project_directory.as_deref(),
    )?;
    let plan = load_compose_plan(&files)?;

    let mut target = if let Some(name) = service {
        let available: Vec<String> = plan
            .services
            .iter()
            .map(|s| s.target_name.clone())
            .collect();
        plan.services
            .into_iter()
            .find(|s| s.target_name == name)
            .ok_or_else(|| {
                let avail_msg = if available.is_empty() {
                    "none".to_string()
                } else {
                    available.join(", ")
                };
                BaoError::InvalidConfig {
                    location: "--service".to_string(),
                    message: format!(
                        "service `{name}` has no x-openbao config (available: {avail_msg})"
                    ),
                }
            })?
    } else if let Some(first) = plan.services.into_iter().next() {
        first
    } else {
        plan.top_level_interpolation.ok_or(BaoError::MissingPath)?
    };

    if let Some(a) = explicit_addr {
        target.addrs = normalize_addrs(a.split(',').map(String::from).collect(), "--addr")?;
    }
    if let Some(p) = explicit_approle {
        target.approle = Some(p.clone());
    }
    if let Some(t) = explicit_token_file {
        target.token_file = Some(t.clone());
    }
    if let Some(ns) = explicit_namespace {
        target.namespace = Some(ns.to_string());
    }

    let path_spec = target.paths.last().cloned().ok_or(BaoError::MissingPath)?;
    Ok(TargetSelection { target, path_spec })
}

async fn run_diff(
    compose_globals: &cli::ComposeGlobalArgs,
    cmd: DiffCommand,
) -> Result<ExitCode, BaoError> {
    let opts = ClientOptions::from_env_and_flag(cmd.strict_perms);
    let sel = select_target(
        compose_globals,
        cmd.service.as_deref(),
        cmd.path.as_deref(),
        cmd.addr.as_deref(),
        cmd.approle.as_ref(),
        cmd.token_file.as_ref(),
        cmd.namespace.as_deref(),
    )?;

    let local = parse_dotenv_file(&cmd.file)?;
    let skip = parse_skip_list(&cmd.skip);
    let remote = fetch_single_path(&sel.target, &sel.path_spec, true, opts).await?;
    let diff = compute_diff(&local, &remote.data, &skip, cmd.keys_only);

    if cmd.json {
        let out = serde_json::json!({
            "path": sel.path_spec.path,
            "addr": remote.addr,
            "version": remote.version,
            "keys_only": cmd.keys_only,
            "diff": diff,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        let ver_str = remote
            .version
            .map(|v| format!(" (version {v})"))
            .unwrap_or_else(|| " (not yet created)".to_string());
        println!(
            "Diff {} <-> {}:{}{ver_str} (values hidden)",
            cmd.file.display(),
            remote.addr,
            sel.path_spec.path
        );
        print_diff(&diff);
    }

    let failed = if cmd.keys_only {
        diff.has_missing_in_remote()
    } else {
        diff.has_drift()
    };
    if cmd.strict && failed {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

async fn run_push(
    compose_globals: &cli::ComposeGlobalArgs,
    cmd: PushCommand,
) -> Result<ExitCode, BaoError> {
    if cmd.file.is_none() && cmd.prompt_missing.is_none() {
        return Err(BaoError::InvalidConfig {
            location: "push".to_string(),
            message: "provide a local .env FILE or --prompt-missing <EXAMPLE> (e.g. `docker bao push .env --path secret/data/app`)"
                .to_string(),
        });
    }

    let opts = ClientOptions::from_env_and_flag(cmd.strict_perms);
    let sel = select_target(
        compose_globals,
        cmd.service.as_deref(),
        cmd.path.as_deref(),
        cmd.addr.as_deref(),
        None,
        cmd.token_file.as_ref(),
        cmd.namespace.as_deref(),
    )?;

    let token = resolve_write_token(cmd.token_file.as_ref(), opts)?;
    let mut read_target = sel.target.clone();
    read_target.approle = None;
    read_target.auth_method = Some("token".to_string());
    read_target.jwt_file = None;
    read_target.jwt_env = None;
    read_target.jwt_role = None;
    let remote = fetch_single_path_with_token(&read_target, &sel.path_spec, &token, opts).await?;

    let skip = parse_skip_list(&cmd.skip);
    let mut desired: BTreeMap<String, Zeroizing<String>> = if let Some(ref f) = cmd.file {
        parse_dotenv_file(f)?
    } else {
        remote.data.clone()
    };

    if let Some(ref example_file) = cmd.prompt_missing {
        let example = parse_dotenv_file(example_file)?;
        for key in example.keys() {
            if skip.contains(key) || remote.data.contains_key(key) || desired.contains_key(key) {
                continue;
            }
            let val = prompt_secret(&format!("Enter value for missing key `{key}` (hidden): "))?;
            desired.insert(key.clone(), val);
        }
    }

    let diff = compute_diff(&desired, &remote.data, &skip, false);
    let ver_str = remote
        .version
        .map(|v| format!("version {v}"))
        .unwrap_or_else(|| "new path".to_string());
    println!(
        "Target: {} ({}, {})",
        sel.path_spec.path, remote.addr, ver_str
    );
    print_diff(&diff);

    if !diff.has_any_change(cmd.prune) {
        println!("Already in sync; nothing to write.");
        return Ok(ExitCode::SUCCESS);
    }

    if cmd.dry_run {
        println!("Dry run: no changes written to OpenBao.");
        return Ok(ExitCode::SUCCESS);
    }

    if !cmd.yes && !confirm_prompt("Write these changes to OpenBao? [y/N]: ")? {
        return Err(BaoError::Aborted("cancelled by user".to_string()));
    }

    let mut payload: BTreeMap<String, Zeroizing<String>> = if cmd.prune {
        BTreeMap::new()
    } else {
        remote.data.clone()
    };
    for (k, v) in desired {
        if skip.contains(&k) {
            continue;
        }
        payload.insert(k, v);
    }

    let cas_version = if cmd.no_cas {
        None
    } else {
        Some(remote.version.unwrap_or(0))
    };

    let (used_addr, new_ver) = write_single_kv2_path(
        &read_target,
        &sel.path_spec.path,
        &token,
        &payload,
        cas_version,
        opts,
    )
    .await?;

    let ver_label = new_ver
        .map(|v| format!("version {v}"))
        .unwrap_or_else(|| "ok".to_string());
    println!(
        "Synced {} keys to {used_addr}/v1/{} ({ver_label}; zero files written to disk).",
        payload.len(),
        sel.path_spec.path
    );
    Ok(ExitCode::SUCCESS)
}

async fn fetch_single_path_with_token(
    target: &ResolvedOpenBaoTarget,
    path_spec: &ResolvedPathSpec,
    token: &Zeroizing<String>,
    opts: ClientOptions,
) -> Result<openbao::FetchedSinglePath, BaoError> {
    openbao::fetch_single_path_with_token(target, path_spec, token, true, opts).await
}

fn resolve_write_token(
    token_file: Option<&PathBuf>,
    opts: ClientOptions,
) -> Result<Zeroizing<String>, BaoError> {
    if let Some(p) = token_file {
        check_file_permissions(p, opts.strict_perms)?;
        let raw =
            Zeroizing::new(
                fs::read_to_string(p).map_err(|source| BaoError::CredFileRead {
                    path: p.clone(),
                    source,
                })?,
            );
        let tok = raw.trim();
        if tok.is_empty() {
            return Err(BaoError::CredFileParse {
                path: p.clone(),
                message: "token file is empty".to_string(),
            });
        }
        return Ok(Zeroizing::new(tok.to_string()));
    }

    if let Ok(tok) = env::var("BAO_TOKEN").or_else(|_| env::var("VAULT_TOKEN"))
        && !tok.trim().is_empty()
    {
        return Ok(Zeroizing::new(tok.trim().to_string()));
    }

    let prompted = prompt_secret("Paste OpenBao write token (hidden): ")?;
    if prompted.trim().is_empty() {
        return Err(BaoError::Aborted("empty token".to_string()));
    }
    Ok(Zeroizing::new(prompted.trim().to_string()))
}

fn print_diff(diff: &SecretDiff) {
    for k in &diff.added {
        println!("  + {k}  (only in local file)");
    }
    for k in &diff.changed {
        println!("  ~ {k}  (value differs)");
    }
    for k in &diff.removed {
        println!("  - {k}  (only in OpenBao)");
    }
    println!(
        "Summary: +{} add, ~{} change, -{} only-remote, ={} match",
        diff.added.len(),
        diff.changed.len(),
        diff.removed.len(),
        diff.unchanged.len()
    );
}

fn confirm_prompt(prompt: &str) -> Result<bool, BaoError> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let trimmed = line.trim().to_ascii_lowercase();
    Ok(matches!(trimmed.as_str(), "y" | "yes"))
}

fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, BaoError> {
    eprint!("{prompt}");
    io::stderr().flush()?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let stdin = io::stdin();
        let fd = stdin.as_raw_fd();
        let mut orig = unsafe { std::mem::zeroed::<libc::termios>() };
        let is_tty = unsafe { libc::tcgetattr(fd, &mut orig) } == 0;

        struct RestoreGuard {
            fd: i32,
            orig: libc::termios,
            active: bool,
        }
        impl Drop for RestoreGuard {
            fn drop(&mut self) {
                if self.active {
                    unsafe {
                        libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
                    }
                }
            }
        }

        let guard = RestoreGuard {
            fd,
            orig,
            active: is_tty,
        };
        if is_tty {
            let mut noecho = orig;
            noecho.c_lflag &= !libc::ECHO;
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &noecho);
            }
        }

        let mut buf = Zeroizing::new(String::new());
        let res = stdin.lock().read_line(&mut buf);
        drop(guard);
        eprintln!();
        res?;
        while buf.ends_with('\n') || buf.ends_with('\r') {
            buf.pop();
        }
        Ok(buf)
    }

    #[cfg(not(unix))]
    {
        eprintln!("(note: set BAO_TOKEN env var to avoid terminal echo on Windows)");
        let mut buf = Zeroizing::new(String::new());
        io::stdin().lock().read_line(&mut buf)?;
        while buf.ends_with('\n') || buf.ends_with('\r') {
            buf.pop();
        }
        Ok(buf)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_with_secrets(
    docker_global_flags: &[String],
    compose_globals: &cli::ComposeGlobalArgs,
    plan: &ComposePlan,
    include_file_flags: bool,
    subcommand: &str,
    subcommand_args: &[String],
    inject_services: bool,
    mask_values: bool,
    opts: ClientOptions,
) -> Result<ExitCode, BaoError> {
    let has_secret_files = plan.services.iter().any(|s| !s.secret_files.is_empty());
    let project_key = derive_project_key(compose_globals, plan);
    let mut shm_guard: Option<ShmGuard> = None;

    let override_payload = if inject_services && plan.has_any_targets() {
        let shm_root = if has_secret_files && subcommand != "config" {
            let base = shm_base_dir()?;
            let dir = project_shm_dir(&base, &project_key);
            shm_guard = Some(ShmGuard::new(dir.clone(), true));
            Some(dir)
        } else {
            None
        };
        let fetched = fetch_plan_secrets(plan, shm_root.as_deref(), opts).await?;
        let file_mounts = group_mounts_by_service(fetched.file_mounts);
        Some(build_override_payload(
            fetched.top_level,
            fetched.services,
            file_mounts,
            mask_values,
        )?)
    } else if !inject_services && plan.top_level_interpolation.is_some() {
        let top_only_plan = ComposePlan {
            files: plan.files.clone(),
            top_level_interpolation: plan.top_level_interpolation.clone(),
            services: Vec::new(),
        };
        let fetched = fetch_plan_secrets(&top_only_plan, None, opts).await?;
        Some(build_override_payload(
            fetched.top_level,
            Vec::new(),
            BTreeMap::new(),
            false,
        )?)
    } else {
        None
    };

    let status = run_docker_compose(ComposeInvocation {
        docker_global_flags,
        compose_globals,
        resolved_files: &plan.files,
        include_file_flags,
        subcommand,
        subcommand_args,
        override_payload,
    })?;

    if status.success()
        && matches!(subcommand, "up" | "create")
        && let Some(guard) = shm_guard.as_mut()
    {
        // Keep RAM-backed secret files mounted while containers run; `docker bao down` cleans them up.
        guard.disarm();
    }

    let code = status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1);
    Ok(ExitCode::from(code))
}
