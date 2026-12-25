<h1 align="center">docker-bao</h1>

<p align="center">
  Single-binary Rust Docker CLI plugin that injects OpenBao and Vault KV v1/v2 secrets into Docker Compose in memory with zero <code>.env</code> files on disk. Part of <a href="https://aserith.com">Aserith</a>.
</p>

<p align="center">
  <a href="https://docs.aserith.com/docker-bao">Docs</a> ·
  <a href="https://github.com/aserithhq/docker-bao/releases">Releases</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="./LICENSE">License</a>
</p>

## What it does

- **Zero `.env` files on disk:** Sends generated Compose overrides over an anonymous pipe (`-f /dev/fd/<fd>`) on Unix so secrets never hit persistent storage and `stdin` stays free for interactive commands.
- **Per-service secret isolation:** Uses scoped placeholders so a backend container can receive its full secret path while a frontend container gets only the single key it needs (`only` + `remap`).
- **Short-lived auth and file secrets:** Supports AppRole (with optional response-wrapped `secret_id`), JWT, browser OIDC, userpass/LDAP, OS keyring, and RAM-backed `/dev/shm` `0400` `secret_files` mounts. Minted tokens are revoked on exit via `/v1/auth/token/revoke-self`.
- **One-way drift checks (`diff` & `push`):** Compares local `.env` or `.env.example` files against OpenBao without printing values, and pushes changes up to KV v2 with CAS conflict protection. There is intentionally no `pull` command.
- **Built for real deploys:** Supports HA `addr` failover, retries honoring `Retry-After`, custom CAs, mTLS, `X-Vault-Namespace`, `X-Request-ID`, `required_keys` preflight checks, and `--strict-perms`.

> **Note:** AppRole, `wrap_token`, `userpass`, KV v1/v2 (incl. version pinning), `check`, `config`, `up`, `diff`, `push`, and `/dev/shm` `secret_files` are verified live against **HashiCorp Vault `2.2.3`** (AppRole, `check`, `config`, `up`, `diff`, and `secret_files` also live on **OpenBao `2.7.4`**). HA failover, retries, JWT, LDAP, and OIDC loopback are verified against local HTTP mocks. mTLS and OS keyring writes (macOS Keychain, Windows Credential Manager) are compiled and unit-tested only. See [Testing status](https://docs.aserith.com/docker-bao/reference#security-model--test-coverage).

## Quick Start

1. Download the archive for your platform from [GitHub Releases](https://github.com/aserithhq/docker-bao/releases/latest) (Linux x64/arm64, macOS x64/arm64, Windows x64), verify `SHA256SUMS.txt`, and install it as a Docker CLI plugin:

```bash
curl -fsSLO https://github.com/aserithhq/docker-bao/releases/latest/download/docker-bao-linux-x86_64.tar.gz
curl -fsSLO https://github.com/aserithhq/docker-bao/releases/latest/download/SHA256SUMS.txt
grep 'docker-bao-linux-x86_64.tar.gz' SHA256SUMS.txt | sha256sum -c -
tar -xzf docker-bao-linux-x86_64.tar.gz
install -m 0755 docker-bao ~/.docker/cli-plugins/docker-bao
```

On Windows, place `docker-bao.exe` in `%USERPROFILE%\.docker\cli-plugins\`. For macOS, ARM64, and provenance verification (`gh attestation verify`), see [Getting Started](https://docs.aserith.com/docker-bao/getting-started).

2. Add `x-openbao` to `docker-compose.yml` (modeled on our production multi-service setup, where `web` receives only `ORIGIN` instead of backend credentials):

```yaml
name: myapp

x-openbao:
  addr: http://127.0.0.1:8200
  approle: /etc/openbao/approle/myapp.env

services:
  server:
    image: ghcr.io/example/myapp/server:latest
    restart: unless-stopped
    read_only: true
    mem_limit: 128m
    tmpfs:
      - /tmp
    environment:
      BIND_ADDR: "0.0.0.0:4000"
    x-openbao:
      path: secret/data/prod/myapp

  web:
    image: ghcr.io/example/myapp/web:latest
    restart: unless-stopped
    depends_on:
      - server
    read_only: true
    mem_limit: 256m
    tmpfs:
      - /tmp
    environment:
      PORT: "3000"
    x-openbao:
      path: secret/data/prod/myapp
      only:
        - PUBLIC_ORIGIN
      remap:
        PUBLIC_ORIGIN: ORIGIN
```

3. Validate, preview masked config, and deploy:

```bash
docker bao check
docker bao config
docker bao up -d
docker bao exec web -- printenv ORIGIN
```

Other common commands: `docker bao login --method oidc --addr https://bao.example.com`, `docker bao diff .env.example --service server --keys-only --strict`, `docker bao push .env --path secret/data/prod/myapp --dry-run`, and `docker bao down`. See the [Reference](https://docs.aserith.com/docker-bao/reference) for every command, flag, and exit code.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

## License

MIT. See [LICENSE](./LICENSE).
