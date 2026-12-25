use crate::error::BaoError;
use zeroize::Zeroizing;

pub const KEYRING_SERVICE: &str = "docker-bao";

pub fn keyring_account(addr: &str, namespace: Option<&str>) -> String {
    let clean_addr = addr.trim().trim_end_matches('/');
    match namespace.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ns) => format!("{clean_addr}|{ns}"),
        None => clean_addr.to_string(),
    }
}

/// Stores an OpenBao token in the OS keyring without exposing the token on argv.
pub fn store_token(addr: &str, namespace: Option<&str>, token: &str) -> Result<(), BaoError> {
    let account = keyring_account(addr, namespace);
    store_impl(&account, token)
}

/// Looks up an OpenBao token from the OS keyring. Returns `Ok(None)` if not present.
pub fn get_token(
    addr: &str,
    namespace: Option<&str>,
) -> Result<Option<Zeroizing<String>>, BaoError> {
    let account = keyring_account(addr, namespace);
    get_impl(&account)
}

/// Deletes an OpenBao token from the OS keyring. Returns `Ok(true)` if removed.
pub fn delete_token(addr: &str, namespace: Option<&str>) -> Result<bool, BaoError> {
    let account = keyring_account(addr, namespace);
    delete_impl(&account)
}

#[cfg(target_os = "macos")]
fn store_impl(account: &str, token: &str) -> Result<(), BaoError> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    // macOS `security -i` accepts commands via stdin so the token never appears in `ps` argv.
    let escaped_acct = account.replace('\\', "\\\\").replace('"', "\\\"");
    let escaped_tok = token.replace('\\', "\\\\").replace('"', "\\\"");
    let cmd_line = format!(
        "add-generic-password -U -s \"{KEYRING_SERVICE}\" -a \"{escaped_acct}\" -w \"{escaped_tok}\"\n"
    );

    let mut child = Command::new("security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| BaoError::Keyring(format!("failed to invoke macOS security CLI: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cmd_line.as_bytes())
            .map_err(|e| BaoError::Keyring(format!("failed writing to security stdin: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| BaoError::Keyring(format!("failed waiting on security CLI: {e}")))?;
    if !out.status.success() {
        return Err(BaoError::Keyring(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn get_impl(account: &str) -> Result<Option<Zeroizing<String>>, BaoError> {
    use std::process::Command;

    let out = Command::new("security")
        .args([
            "find-generic-password",
            "-s",
            KEYRING_SERVICE,
            "-a",
            account,
            "-w",
        ])
        .output()
        .map_err(|e| BaoError::Keyring(format!("failed to invoke macOS security CLI: {e}")))?;
    if !out.status.success() {
        return Ok(None);
    }
    let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if tok.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(tok)))
}

#[cfg(target_os = "macos")]
fn delete_impl(account: &str) -> Result<bool, BaoError> {
    use std::process::Command;

    let out = Command::new("security")
        .args([
            "delete-generic-password",
            "-s",
            KEYRING_SERVICE,
            "-a",
            account,
        ])
        .output()
        .map_err(|e| BaoError::Keyring(format!("failed to invoke macOS security CLI: {e}")))?;
    Ok(out.status.success())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn store_impl(account: &str, token: &str) -> Result<(), BaoError> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("secret-tool")
        .args([
            "store",
            "--label=docker-bao OpenBao token",
            "service",
            KEYRING_SERVICE,
            "account",
            account,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            BaoError::Keyring(format!(
                "secret-tool unavailable ({e}); install libsecret-tools, use BAO_TOKEN, or re-run login with --no-keyring --print-token"
            ))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(token.as_bytes())
            .map_err(|e| BaoError::Keyring(format!("failed writing to secret-tool stdin: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| BaoError::Keyring(format!("failed waiting on secret-tool: {e}")))?;
    if !out.status.success() {
        return Err(BaoError::Keyring(format!(
            "secret-tool store failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn get_impl(account: &str) -> Result<Option<Zeroizing<String>>, BaoError> {
    use std::process::Command;

    let out = match Command::new("secret-tool")
        .args(["lookup", "service", KEYRING_SERVICE, "account", account])
        .output()
    {
        Ok(o) => o,
        Err(_) => return Ok(None),
    };
    if !out.status.success() {
        return Ok(None);
    }
    let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if tok.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(tok)))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn delete_impl(account: &str) -> Result<bool, BaoError> {
    use std::process::Command;

    let out = Command::new("secret-tool")
        .args(["clear", "service", KEYRING_SERVICE, "account", account])
        .output()
        .map_err(|e| {
            BaoError::Keyring(format!(
                "secret-tool unavailable ({e}); install libsecret-tools, or use BAO_TOKEN"
            ))
        })?;
    Ok(out.status.success())
}

#[cfg(windows)]
mod win_cred {
    use std::ffi::c_void;

    pub const CRED_TYPE_GENERIC: u32 = 1;
    pub const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;

    #[repr(C)]
    pub struct FileTime {
        pub dw_low_date_time: u32,
        pub dw_high_date_time: u32,
    }

    #[repr(C)]
    pub struct CredentialW {
        pub flags: u32,
        pub cred_type: u32,
        pub target_name: *const u16,
        pub comment: *const u16,
        pub last_written: FileTime,
        pub credential_blob_size: u32,
        pub credential_blob: *mut u8,
        pub persist: u32,
        pub attribute_count: u32,
        pub attributes: *const c_void,
        pub target_alias: *const u16,
        pub user_name: *const u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        pub fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        pub fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        pub fn CredFree(buffer: *mut c_void);
    }

    pub fn wide(s: &str) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
}

#[cfg(windows)]
fn target_name(account: &str) -> String {
    format!("{KEYRING_SERVICE}:{account}")
}

#[cfg(windows)]
fn store_impl(account: &str, token: &str) -> Result<(), BaoError> {
    use win_cred::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CredWriteW, CredentialW, FileTime, wide,
    };

    let target = wide(&target_name(account));
    let user = wide(account);
    let mut blob = Zeroizing::new(token.as_bytes().to_vec());
    let cred = CredentialW {
        flags: 0,
        cred_type: CRED_TYPE_GENERIC,
        target_name: target.as_ptr(),
        comment: std::ptr::null(),
        last_written: FileTime {
            dw_low_date_time: 0,
            dw_high_date_time: 0,
        },
        credential_blob_size: u32::try_from(blob.len())
            .map_err(|_| BaoError::Keyring("token exceeds Windows credential size limit".into()))?,
        credential_blob: blob.as_mut_ptr(),
        persist: CRED_PERSIST_LOCAL_MACHINE,
        attribute_count: 0,
        attributes: std::ptr::null(),
        target_alias: std::ptr::null(),
        user_name: user.as_ptr(),
    };

    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        return Err(BaoError::Keyring(format!(
            "Windows CredWriteW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn get_impl(account: &str) -> Result<Option<Zeroizing<String>>, BaoError> {
    use win_cred::{CRED_TYPE_GENERIC, CredFree, CredReadW, CredentialW, wide};

    let target = wide(&target_name(account));
    let mut ptr: *mut CredentialW = std::ptr::null_mut();
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
    if ok == 0 || ptr.is_null() {
        return Ok(None);
    }

    let result = unsafe {
        let cred = &*ptr;
        if cred.credential_blob.is_null() || cred.credential_blob_size == 0 {
            None
        } else {
            let slice = std::slice::from_raw_parts(
                cred.credential_blob,
                cred.credential_blob_size as usize,
            );
            let raw = Zeroizing::new(String::from_utf8_lossy(slice).into_owned());
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(Zeroizing::new(trimmed.to_string()))
            }
        }
    };
    unsafe { CredFree(ptr.cast()) };
    Ok(result)
}

#[cfg(windows)]
fn delete_impl(account: &str) -> Result<bool, BaoError> {
    use win_cred::{CRED_TYPE_GENERIC, CredDeleteW, wide};

    let target = wide(&target_name(account));
    let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    Ok(ok != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_stable_keyring_account_keys() {
        assert_eq!(
            keyring_account("https://bao.example.com/", None),
            "https://bao.example.com"
        );
        assert_eq!(
            keyring_account("https://bao.example.com", Some("team-a")),
            "https://bao.example.com|team-a"
        );
    }
}
