use crate::error::BaoError;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct MaterializedFileMount {
    pub service: String,
    pub host_path: PathBuf,
    pub container_target: String,
}

pub struct ShmGuard {
    root_dir: Option<PathBuf>,
    cleanup_on_drop: bool,
}

impl ShmGuard {
    pub fn new(root_dir: PathBuf, cleanup_on_drop: bool) -> Self {
        Self {
            root_dir: Some(root_dir),
            cleanup_on_drop,
        }
    }

    pub fn disarm(&mut self) {
        self.cleanup_on_drop = false;
    }
}

impl Drop for ShmGuard {
    fn drop(&mut self) {
        if self.cleanup_on_drop
            && let Some(dir) = self.root_dir.take()
        {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Resolves the RAM-backed directory for in-memory secret file mounts.
/// Uses `DOCKER_BAO_SHM_DIR` when set, otherwise `/dev/shm/docker-bao`.
pub fn shm_base_dir() -> Result<PathBuf, BaoError> {
    if let Ok(custom) = std::env::var("DOCKER_BAO_SHM_DIR")
        && !custom.trim().is_empty()
    {
        return Ok(PathBuf::from(custom.trim()));
    }

    #[cfg(unix)]
    {
        let dev_shm = Path::new("/dev/shm");
        if dev_shm.is_dir() {
            return Ok(dev_shm.join("docker-bao"));
        }
        Err(BaoError::InvalidConfig {
            location: "secret_files".into(),
            message: "/dev/shm is unavailable; mount a tmpfs or set DOCKER_BAO_SHM_DIR".into(),
        })
    }

    #[cfg(not(unix))]
    {
        Err(BaoError::InvalidConfig {
            location: "secret_files".into(),
            message: "in-memory secret_files require Unix tmpfs (/dev/shm)".into(),
        })
    }
}

pub fn sanitize_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "default".to_string()
    } else {
        out
    }
}

pub fn project_shm_dir(base: &Path, project_key: &str) -> PathBuf {
    base.join(sanitize_segment(project_key))
}

pub fn cleanup_project_shm(project_key: &str) {
    if let Ok(base) = shm_base_dir() {
        let dir = project_shm_dir(&base, project_key);
        if dir.exists() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Writes secret bytes strictly to RAM-backed tmpfs with restrictive permissions (`0400` default).
pub fn write_secret_file(host_path: &Path, bytes: &[u8], mode: u32) -> Result<(), BaoError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

        if let Some(parent) = host_path.parent() {
            let mut db = std::fs::DirBuilder::new();
            db.recursive(true).mode(0o700);
            db.create(parent).map_err(|e| BaoError::InvalidConfig {
                location: "secret_files".into(),
                message: format!("failed to create shm dir {}: {e}", parent.display()),
            })?;
        }
        // Remove previous read-only file before recreating so mode 0400 can be updated cleanly.
        let _ = std::fs::remove_file(host_path);

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(host_path)
            .map_err(|e| BaoError::InvalidConfig {
                location: "secret_files".into(),
                message: format!("failed to create secret file {}: {e}", host_path.display()),
            })?;
        file.write_all(bytes).map_err(|e| BaoError::InvalidConfig {
            location: "secret_files".into(),
            message: format!("failed to write secret file {}: {e}", host_path.display()),
        })?;
        file.flush().map_err(|e| BaoError::InvalidConfig {
            location: "secret_files".into(),
            message: format!("failed to flush secret file {}: {e}", host_path.display()),
        })?;
        let final_mode = mode & 0o777;
        file.set_permissions(std::fs::Permissions::from_mode(final_mode))
            .map_err(|e| BaoError::InvalidConfig {
                location: "secret_files".into(),
                message: format!("failed to chmod secret file {}: {e}", host_path.display()),
            })?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (host_path, bytes, mode);
        Err(BaoError::InvalidConfig {
            location: "secret_files".into(),
            message: "in-memory secret_files require Unix tmpfs (/dev/shm)".into(),
        })
    }
}

pub fn parse_octal_mode(raw: Option<&str>) -> Result<u32, BaoError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0o400);
    };
    let clean = s.strip_prefix("0o").unwrap_or(s);
    let parsed = u32::from_str_radix(clean, 8).map_err(|_| BaoError::InvalidConfig {
        location: "secret_files.mode".into(),
        message: format!("invalid octal mode `{s}` (expected e.g. \"0400\")"),
    })?;
    if parsed > 0o777 {
        return Err(BaoError::InvalidConfig {
            location: "secret_files.mode".into(),
            message: format!("mode `{s}` out of range"),
        });
    }
    Ok(parsed)
}

/// Minimal RFC 4648 base64 decoder (ignores ASCII whitespace) to avoid adding new crate deps.
pub fn decode_base64(input: &str) -> Result<Zeroizing<Vec<u8>>, BaoError> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    if !cleaned.len().is_multiple_of(4) {
        return Err(BaoError::InvalidConfig {
            location: "secret_files.base64".into(),
            message: "invalid base64 length".into(),
        });
    }

    let mut out = Zeroizing::new(Vec::with_capacity(cleaned.len() / 4 * 3));
    for chunk in cleaned.as_chunks::<4>().0 {
        let a = val(chunk[0]).ok_or_else(|| BaoError::InvalidConfig {
            location: "secret_files.base64".into(),
            message: "invalid base64 character".into(),
        })?;
        let b = val(chunk[1]).ok_or_else(|| BaoError::InvalidConfig {
            location: "secret_files.base64".into(),
            message: "invalid base64 character".into(),
        })?;
        out.push((a << 2) | (b >> 4));

        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or_else(|| BaoError::InvalidConfig {
                location: "secret_files.base64".into(),
                message: "invalid base64 character".into(),
            })?;
            out.push(((b & 0x0f) << 4) | (c >> 2));

            if chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or_else(|| BaoError::InvalidConfig {
                    location: "secret_files.base64".into(),
                    message: "invalid base64 character".into(),
                })?;
                out.push(((c & 0x03) << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err(BaoError::InvalidConfig {
                location: "secret_files.base64".into(),
                message: "invalid base64 padding".into(),
            });
        }
    }
    Ok(out)
}

pub fn group_mounts_by_service(
    mounts: Vec<MaterializedFileMount>,
) -> BTreeMap<String, Vec<(PathBuf, String)>> {
    let mut map: BTreeMap<String, Vec<(PathBuf, String)>> = BTreeMap::new();
    for m in mounts {
        map.entry(m.service)
            .or_default()
            .push((m.host_path, m.container_target));
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64_and_whitespace() {
        assert_eq!(decode_base64("aGVsbG8=").unwrap().as_slice(), b"hello");
        assert_eq!(
            decode_base64("aGVs\nbG8gd29ybGQ=").unwrap().as_slice(),
            b"hello world"
        );
        assert!(decode_base64("abc").is_err());
    }

    #[test]
    fn parses_octal_modes() {
        assert_eq!(parse_octal_mode(None).unwrap(), 0o400);
        assert_eq!(parse_octal_mode(Some("0440")).unwrap(), 0o440);
        assert_eq!(parse_octal_mode(Some("0o600")).unwrap(), 0o600);
        assert!(parse_octal_mode(Some("999")).is_err());
    }

    #[test]
    fn sanitizes_shm_path_segments() {
        assert_eq!(sanitize_segment("my/app:prod"), "my_app_prod");
    }
}
