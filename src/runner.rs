use crate::cli::ComposeGlobalArgs;
use crate::compose::OverridePayload;
use crate::error::BaoError;
use std::env;
use std::io::Write;
use std::path::PathBuf;
#[cfg(not(unix))]
use std::process::Stdio;
use std::process::{Command, ExitStatus};

pub struct ComposeInvocation<'a> {
    pub docker_global_flags: &'a [String],
    pub compose_globals: &'a ComposeGlobalArgs,
    pub resolved_files: &'a [PathBuf],
    pub include_file_flags: bool,
    pub subcommand: &'a str,
    pub subcommand_args: &'a [String],
    pub override_payload: Option<OverridePayload>,
}

pub fn run_docker_compose(inv: ComposeInvocation<'_>) -> Result<ExitStatus, BaoError> {
    let docker_bin = env::var("DOCKER_BAO_DOCKER_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "docker".to_string());

    let mut cmd = Command::new(&docker_bin);
    cmd.args(inv.docker_global_flags);
    cmd.arg("compose");

    if inv.include_file_flags {
        for f in inv.resolved_files {
            cmd.arg("-f").arg(f);
        }
    }

    if let Some(project) = &inv.compose_globals.project_name {
        cmd.arg("-p").arg(project);
    }
    if let Some(dir) = &inv.compose_globals.project_directory {
        cmd.arg("--project-directory").arg(dir);
    }
    for profile in &inv.compose_globals.profiles {
        cmd.arg("--profile").arg(profile);
    }
    for env_file in &inv.compose_globals.env_files {
        cmd.arg("--env-file").arg(env_file);
    }

    let has_override_yaml = inv
        .override_payload
        .as_ref()
        .is_some_and(|p| !p.yaml.is_empty());

    if let Some(payload) = &inv.override_payload {
        for (k, v) in &payload.env_vars {
            cmd.env(k, v.as_str());
        }
    }

    #[cfg(unix)]
    let unix_pipe = if has_override_yaml {
        use std::os::unix::io::AsRawFd;
        use std::os::unix::process::CommandExt;

        let (reader, writer) = std::io::pipe()?;
        let raw_fd = reader.as_raw_fd();
        cmd.arg("-f").arg(format!("/dev/fd/{raw_fd}"));
        // Clear FD_CLOEXEC in the child right before exec so docker compose can open /dev/fd/<raw_fd>
        // while keeping stdin (fd 0) completely untouched.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(raw_fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Some((reader, writer))
    } else {
        None
    };

    #[cfg(not(unix))]
    let use_stdin_override = if has_override_yaml {
        cmd.arg("-f").arg("-");
        cmd.stdin(Stdio::piped());
        true
    } else {
        false
    };

    cmd.arg(inv.subcommand);
    cmd.args(inv.subcommand_args);

    #[cfg(unix)]
    {
        if let Some((reader, mut writer)) = unix_pipe {
            let yaml_bytes = inv
                .override_payload
                .as_ref()
                .map(|p| p.yaml.as_bytes().to_vec())
                .unwrap_or_default();
            let mut child = cmd.spawn()?;
            drop(reader);

            let writer_handle = std::thread::spawn(move || {
                let _ = writer.write_all(&yaml_bytes);
                let _ = writer.flush();
            });

            let status = child.wait()?;
            let _ = writer_handle.join();
            return Ok(status);
        }
        let status = cmd.status()?;
        Ok(status)
    }

    #[cfg(not(unix))]
    {
        if use_stdin_override {
            let yaml_bytes = inv
                .override_payload
                .as_ref()
                .map(|p| p.yaml.as_bytes().to_vec())
                .unwrap_or_default();
            let mut child = cmd.spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                let writer_handle = std::thread::spawn(move || {
                    let _ = stdin.write_all(&yaml_bytes);
                    let _ = stdin.flush();
                });
                let status = child.wait()?;
                let _ = writer_handle.join();
                return Ok(status);
            }
            return Ok(child.wait()?);
        }
        let status = cmd.status()?;
        Ok(status)
    }
}
