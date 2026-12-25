use crate::error::BaoError;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[derive(Serialize)]
struct OidcAuthUrlRequest<'a> {
    role: &'a str,
    redirect_uri: &'a str,
    client_nonce: &'a str,
}

#[derive(Deserialize)]
struct OidcAuthUrlResponse {
    data: Option<OidcAuthUrlData>,
}

#[derive(Deserialize)]
struct OidcAuthUrlData {
    auth_url: Option<String>,
}

#[derive(Deserialize)]
struct LoginTokenResponse {
    auth: Option<LoginTokenAuth>,
}

#[derive(Deserialize)]
struct LoginTokenAuth {
    client_token: Option<String>,
}

#[derive(Serialize)]
struct PasswordLoginRequest<'a> {
    password: &'a str,
}

pub struct OidcLoginOptions<'a> {
    pub client: &'a Client,
    pub addr: &'a str,
    pub auth_mount: &'a str,
    pub role: &'a str,
    pub namespace: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub listen_port: u16,
    pub no_open: bool,
}

fn random_hex(num_bytes: usize) -> Result<String, BaoError> {
    let mut buf = vec![0u8; num_bytes];
    fill_os_random(&mut buf)?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), BaoError> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| BaoError::InvalidConfig {
        location: "oidc".into(),
        message: format!("failed to open /dev/urandom: {e}"),
    })?;
    f.read_exact(buf).map_err(|e| BaoError::InvalidConfig {
        location: "oidc".into(),
        message: format!("failed to read random nonce: {e}"),
    })
}

#[cfg(windows)]
fn fill_os_random(buf: &mut [u8]) -> Result<(), BaoError> {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn SystemFunction036(random_buffer: *mut u8, random_buffer_length: u32) -> u8;
    }
    let len = u32::try_from(buf.len()).map_err(|_| BaoError::InvalidConfig {
        location: "oidc".into(),
        message: "random buffer too large".into(),
    })?;
    let ok = unsafe { SystemFunction036(buf.as_mut_ptr(), len) };
    if ok == 0 {
        return Err(BaoError::InvalidConfig {
            location: "oidc".into(),
            message: "OS random generator failed".into(),
        });
    }
    Ok(())
}

fn apply_headers(
    mut req: reqwest::RequestBuilder,
    namespace: Option<&str>,
    request_id: Option<&str>,
) -> reqwest::RequestBuilder {
    if let Some(ns) = namespace {
        req = req.header("X-Vault-Namespace", ns);
    }
    if let Some(rid) = request_id {
        req = req.header("X-Request-ID", rid);
    }
    req
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn extract_state_from_auth_url(auth_url: &str) -> Option<String> {
    let (_, query) = auth_url.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    parse_query_params(query).remove("state")
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
    #[cfg(windows)]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

/// Performs interactive browser OIDC login against OpenBao's `/auth/{mount}/oidc/*` endpoints
/// using a local loopback callback listener on `127.0.0.1:<listen_port>/oidc/callback`.
pub async fn oidc_browser_login(opts: OidcLoginOptions<'_>) -> Result<Zeroizing<String>, BaoError> {
    let mount = opts.auth_mount.trim().trim_matches('/');
    let listener = TcpListener::bind(("127.0.0.1", opts.listen_port))
        .await
        .map_err(|e| BaoError::InvalidConfig {
            location: "oidc".into(),
            message: format!(
                "failed to bind callback listener on 127.0.0.1:{}: {e} (try --listen-port <port> and add it to allowed_redirect_uris)",
                opts.listen_port
            ),
        })?;
    let port = listener
        .local_addr()
        .map_err(|e| BaoError::InvalidConfig {
            location: "oidc".into(),
            message: format!("failed to read listener port: {e}"),
        })?
        .port();
    let redirect_uri = format!("http://localhost:{port}/oidc/callback");
    let client_nonce = random_hex(24)?;

    let auth_url_endpoint = format!("/v1/auth/{mount}/oidc/auth_url");
    let url = format!("{}{auth_url_endpoint}", opts.addr.trim_end_matches('/'));
    let resp = apply_headers(
        opts.client.post(&url).json(&OidcAuthUrlRequest {
            role: opts.role,
            redirect_uri: &redirect_uri,
            client_nonce: &client_nonce,
        }),
        opts.namespace,
        opts.request_id,
    )
    .send()
    .await
    .map_err(|source| BaoError::Http {
        context: auth_url_endpoint.clone(),
        source,
    })?;

    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        if matches!(code, 400 | 404) {
            eprintln!(
                "docker-bao: hint: verify OIDC role `{}` and mount `{mount}` exist, and that `{redirect_uri}` is in allowed_redirect_uris",
                opts.role
            );
        }
        return Err(BaoError::ApiStatus {
            status: code,
            endpoint: auth_url_endpoint,
        });
    }

    let parsed: OidcAuthUrlResponse = resp.json().await.map_err(|_| BaoError::ApiMalformed {
        endpoint: auth_url_endpoint.clone(),
        message: "invalid JSON in oidc/auth_url response".into(),
    })?;
    let auth_url = parsed
        .data
        .and_then(|d| d.auth_url)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BaoError::ApiMalformed {
            endpoint: auth_url_endpoint,
            message: "missing data.auth_url".into(),
        })?;

    let expected_state = extract_state_from_auth_url(&auth_url);
    eprintln!("Open this URL in your browser to sign in to OpenBao:\n  {auth_url}");
    if !opts.no_open {
        try_open_browser(&auth_url);
    }

    let (code, state) = loop {
        let (mut sock, _) = listener
            .accept()
            .await
            .map_err(|e| BaoError::InvalidConfig {
                location: "oidc".into(),
                message: format!("callback listener accept failed: {e}"),
            })?;
        let mut buf = vec![0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            continue;
        }
        let req_text = String::from_utf8_lossy(&buf[..n]);
        let first_line = req_text.lines().next().unwrap_or("");
        let target = first_line.split_whitespace().nth(1).unwrap_or("");
        if !target.starts_with("/oidc/callback") {
            let not_found =
                "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            let _ = sock.write_all(not_found.as_bytes()).await;
            continue;
        }

        let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
        let params = parse_query_params(query);
        if let Some(err_msg) = params.get("error") {
            let body = "<html><body><h2>OpenBao login failed</h2><p>Return to your terminal.</p></body></html>";
            let http = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(http.as_bytes()).await;
            return Err(BaoError::InvalidConfig {
                location: "oidc".into(),
                message: format!("identity provider returned error: {err_msg}"),
            });
        }

        let code = params.get("code").cloned().unwrap_or_default();
        let state = params.get("state").cloned().unwrap_or_default();
        if code.is_empty() || state.is_empty() {
            let bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 21\r\nConnection: close\r\n\r\nMissing code or state";
            let _ = sock.write_all(bad.as_bytes()).await;
            continue;
        }

        let html = "<html><body><h2>OpenBao login complete</h2><p>You can close this tab and return to your terminal.</p></body></html>";
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = sock.write_all(http.as_bytes()).await;
        break (code, state);
    };

    if let Some(exp) = expected_state
        && state != exp
    {
        return Err(BaoError::InvalidConfig {
            location: "oidc".into(),
            message: "OIDC state mismatch; aborting login".into(),
        });
    }

    let cb_endpoint = format!("/v1/auth/{mount}/oidc/callback");
    let cb_url = format!("{}{cb_endpoint}", opts.addr.trim_end_matches('/'));
    let cb_resp = apply_headers(
        opts.client.get(&cb_url).query(&[
            ("state", state.as_str()),
            ("code", code.as_str()),
            ("client_nonce", client_nonce.as_str()),
        ]),
        opts.namespace,
        opts.request_id,
    )
    .send()
    .await
    .map_err(|source| BaoError::Http {
        context: cb_endpoint.clone(),
        source,
    })?;

    if !cb_resp.status().is_success() {
        return Err(BaoError::ApiStatus {
            status: cb_resp.status().as_u16(),
            endpoint: cb_endpoint,
        });
    }

    parse_login_token(cb_resp, &cb_endpoint).await
}

/// Logs in with OpenBao `userpass` or `ldap` auth method (`/v1/auth/{mount}/login/{username}`).
pub async fn password_login(
    client: &Client,
    addr: &str,
    auth_mount: &str,
    namespace: Option<&str>,
    request_id: Option<&str>,
    username: &str,
    password: &Zeroizing<String>,
) -> Result<Zeroizing<String>, BaoError> {
    let mount = auth_mount.trim().trim_matches('/');
    let endpoint = format!("/v1/auth/{mount}/login/{username}");
    let url = format!("{}{endpoint}", addr.trim_end_matches('/'));

    let resp = apply_headers(
        client.post(&url).json(&PasswordLoginRequest {
            password: password.as_str(),
        }),
        namespace,
        request_id,
    )
    .send()
    .await
    .map_err(|source| BaoError::Http {
        context: endpoint.clone(),
        source,
    })?;

    if !resp.status().is_success() {
        return Err(BaoError::ApiStatus {
            status: resp.status().as_u16(),
            endpoint,
        });
    }

    parse_login_token(resp, &endpoint).await
}

async fn parse_login_token(
    resp: reqwest::Response,
    endpoint: &str,
) -> Result<Zeroizing<String>, BaoError> {
    let parsed: LoginTokenResponse = resp.json().await.map_err(|_| BaoError::ApiMalformed {
        endpoint: endpoint.to_string(),
        message: "invalid JSON in login response".into(),
    })?;
    let token = parsed
        .auth
        .and_then(|a| a.client_token)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| BaoError::ApiMalformed {
            endpoint: endpoint.to_string(),
            message: "missing auth.client_token".into(),
        })?;
    Ok(Zeroizing::new(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query_params_and_extracts_state() {
        let params = parse_query_params("state=abc%3D123&code=hello+world");
        assert_eq!(params["state"], "abc=123");
        assert_eq!(params["code"], "hello world");

        assert_eq!(
            extract_state_from_auth_url(
                "https://login.example.com/auth?client_id=1&state=st_xyz&scope=openid"
            )
            .as_deref(),
            Some("st_xyz")
        );
    }

    #[test]
    fn generates_distinct_random_hex_nonces() {
        let a = random_hex(16).unwrap();
        let b = random_hex(16).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }
}
