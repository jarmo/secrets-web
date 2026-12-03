# secrets-web

Self-hosted web interface for [secrets](https://github.com/jarmo/secrets). [secrets-cli](https://github.com/jarmo/secrets-cli) is required for vault creation and user administration; users can activate accounts, manage secrets and change their passwords in the browser.

![Web interface](assets/img/screen.png)

## Installation

Download a binary from [releases](https://github.com/jarmo/secrets-web/releases) and put `secrets-web` in your `PATH`. Install [secrets-cli](https://github.com/jarmo/secrets-cli#readme) **version 8.x or newer** on the server; **do not use older CLI versions**. If you have legacy vaults, see the [legacy vaults note](#legacy-vaults) before upgrading.

## Getting started

First create and activate a user using the CLI, then create a vault:

```sh
secrets user-create alice
secrets user-activate alice
secrets initialize --vault production
```

Enter `alice` when prompted for the vault owner username; initialization does not require her password.

Start the web server with an HTTPS certificate and private key:

```sh
secrets-web serve --cert cert.crt --cert-priv-key cert.key
```

Open [https://localhost:9090](https://localhost:9090) and log in as `alice` with the password chosen during activation. Alice can now view, add, edit and delete secrets in `production`.

The server requires HTTPS, including when running behind a reverse proxy. Use a trusted certificate, such as one issued by [Let's Encrypt](https://letsencrypt.org/), for public deployments.

For authentication rate limiting behind a reverse proxy, explicitly pass `--trusted-proxy=127.0.0.1` (or a comma-separated list of the proxy IPs/CIDRs). With no trusted proxy configured, forwarded client addresses are ignored. Restrict direct access and ensure the edge proxy overwrites untrusted forwarded headers (for a single NGINX edge, `proxy_set_header X-Forwarded-For $remote_addr;`). Do not trust arbitrary networks. TLS is required on the upstream connection as well.

The server has 5-second header, 15-second request-read, 30-second response-write and 60-second idle timeouts. Authentication work is limited to four concurrent operations globally and two per client address (IPv6 /64), with 20 attempts per minute per client. Anonymous passkey login challenges cannot fill the reserved enrollment partition. Use additional connection and rate limits at the reverse proxy for distributed denial-of-service protection. Production HSTS defaults to one year, without subdomains or preload.

## Adding users and vaults

An administrator creates Bob's account with the CLI:

```sh
secrets user-create bob
```

Give Bob the one-time setup code securely. Bob opens `/activate` in the web app, enters his username and code, and chooses his own password (12–1,024 bytes). The code expires after 48 hours.

Once Bob has activated his account, grant him access from the CLI:

```sh
secrets user-add bob --vault production
```

Enter Alice's username and password when prompted by `user-add`. Bob can then log in with his own username and password. To create more vaults, use `secrets initialize` and grant existing users access with `secrets user-add`.

After login, the app shows each user's accessible vaults; if there is only one, it opens directly. The **Settings** page lets users change their password for every vault they can access. No password recovery is provided.

Account login is tied to a random per-tab authorization token held only in JavaScript memory. Refreshing the page, closing the tab, or opening a vault URL in a new tab requires logging in again. Navigation between vaults and Settings works without a reload. The session cookie alone cannot unlock vaults; server-side sessions still expire after 15 minutes of inactivity. The server may retain an unusable session until that expiry.

## Configuration

By default, CLI and web use the same locations:

| Setting | Default |
| --- | --- |
| Configuration | `~/.config/secrets/config.json` |
| Vaults | `~/.config/secrets/vaults` |
| User accounts | `~/.config/secrets/users` |

Both respect `XDG_CONFIG_HOME`. The optional `config.json` must not be group- or world-writable (use `0644` or `0600`) and accepts only `VaultsDir` and `UsersDir`, both absolute paths:

```json
{
  "VaultsDir": "/var/data/vaults",
  "UsersDir": "/var/data/users"
}
```

Omitted or empty properties use their defaults. Vaults are discovered automatically from regular, visible `.json` files directly inside `VaultsDir`; the filename without `.json` is the vault name and URL segment. Create explicitly configured directories before use. Use `--config` to select a different configuration file, `--users-dir` to override `UsersDir`, or `--vaults-dir` to override `VaultsDir`. The server uses command-line overrides before configuration values and defaults. `--vaults-dir` requires an absolute path to an existing directory. The CLI configuration is not modified; make sure CLI administration (especially `user-destroy`) uses the same active vault directory. If the server runs as a different OS user from the CLI, make sure both processes can access the intended configuration, user data and vault files, without making sensitive files publicly readable.

When upgrading from CLI 7.x or web 2.x, replace the old configuration and consolidate active vaults into one directory, following the [CLI migration guide](https://github.com/jarmo/secrets-cli#migrating-configuration-from-cli-7x--web-2x). The old array and `Vaults` property are rejected. Vaults that already use user-only version-2 encryption do not need to be re-encrypted. Upgrade CLI and web together.

Use `secrets-web --help` for other options, including host, port and PID file. `--pid` creates a new file exclusively: existing files (including symbolic links) are rejected. Use a service-owned directory and remove a stale PID file only after confirming that the previous server has stopped. Check the installed version with `secrets-web --version`. Release builds use the Git tag; development builds show a commit identifier (and `-dirty` for uncommitted changes).

## Logging

The server writes structured key/value diagnostics to stderr. By default, it logs startup, write requests, rejected requests and server errors. Use `--debug` to also log successful read requests (including session checks and static assets). For example, append `--debug` to your usual `secrets-web serve` command. Both modes use the same privacy restrictions.

Request diagnostics use HTTP methods, registered route patterns (e.g. `/vaults/:vaultName/:id`), status codes, elapsed milliseconds and fixed reason codes. Authentication failures, passkey ceremony failures, session invalidation, CSRF rejection, rate limiting and storage failures have reason codes. Filesystem errors are classified when possible (e.g. `permission_denied`, `not_found`, `no_space`). Actual request URLs, query parameters, account and vault names, secret IDs, names and values, passwords, cookies, headers, keys, PRF results and raw error messages are not logged. Gin's default access and panic logs are replaced; dependency and HTTP transport diagnostics are reduced to fixed event names. Startup failures return a nonzero exit status and log the failing stage rather than dumping the error.

Each request handled by the diagnostics middleware includes a `request_id` in its log entry and an `X-Request-ID` response header. A single incoming `X-Request-ID` consisting of exactly 32 hexadecimal characters is preserved; otherwise the server generates a random 128-bit ID. To correlate NGINX and application logs, overwrite the incoming header in the proxy configuration and include `$request_id` in your privacy-safe access log format:

```nginx
proxy_set_header X-Request-ID $request_id;
```

Restrict direct access to secrets-web when using a reverse proxy. Header format validation does not guarantee that a caller-supplied ID is random or contains no sensitive information. Request IDs are for diagnostics only, not authorization. Startup, dependency and transport diagnostics outside a request do not have request IDs.

Restrict access to the logs: timestamps, operation types and authentication outcomes can still reveal usage patterns. Reverse proxies, tunnels and external logging systems must be configured separately to avoid recording sensitive request data. The application does not create a log file; the service supervisor or shell can collect stderr.

## Passkeys

Passkeys are optional. Enable them with a stable, trusted origin, for example:

```sh
secrets-web serve --cert cert.crt --cert-priv-key cert.key --webauthn-origin https://secrets.example.com
```

The origin must match the browser URL (including any non-default port). Passkeys require a compatible WebAuthn PRF authenticator, not just ordinary WebAuthn support. Fingerprint, facial recognition, device PIN and security keys are all possible depending on the browser and credential provider. Password login remains available if the device does not support PRF.

Log in with your password and open Settings to add a named passkey. Confirm your current password to add or remove a passkey. Registration also verifies that the credential can unlock your account before saving it. The browser remembers the last successful login method and theme in local storage. These preferences are not sent to the server.

After 30 days without successful password verification in web, passkey logins display a password verification page before showing vaults. Adding or removing a passkey with the correct password also restarts the 30-day period. Select Not now to continue without verification; the reminder returns at the next overdue passkey login. You are never locked out for ignoring the warning. Password changes still require the current password; passkeys cannot reset it. If you forget it, use your remaining passkey access to move secrets to another account while you can. Losing your password and all usable passkeys means permanent loss of account access. There are no recovery keys or administrator overrides.

**Upgrade and password changes:** existing passkeys must be enrolled again once after upgrading. Any subsequent password change, in CLI or web, revokes all passkeys for the current account across origins. Log in with the new password and re-enroll them. Upgrade every web instance using the accounts, and make sure users know their passwords first. Old authenticators may retain obsolete entries; remove them from the device when no longer needed. Password changes do not rotate the identity or vault keys and cannot revoke previously copied keys. Usernames are case-insensitive and stored in lowercase. Usernames ending in `.pending` are reserved; migrate existing affected accounts before upgrading.

Passkey records live separately in `passkeys/` inside the effective user directory. They are not needed to recover using the CLI and your password. Removing the sidecar records removes the corresponding server-side passkey access, not the credentials held by your browser or device. New sidecar filenames include the account fingerprint; obsolete sidecars are ignored, including pre-upgrade files. Old records for destroyed accounts cannot unlock recreated accounts; remove orphaned records only after verifying current access. Restoring an old account and sidecars together, or a removed passkey record for an unchanged account, can restore revoked credentials; revocation cannot invalidate previously copied keys. Local account locks do not coordinate writes on separate synchronized machines.

For local development, use an isolated test user and vault as described below, then run from the web repository:

```sh
make test
go run -mod=vendor . serve --cert none --cert-priv-key none --port 8080 --webauthn-origin http://localhost:8080
```

Open exactly `http://localhost:8080` in a PRF-capable browser. Test password login, enrollment, logout, passkey login, verification, password-confirmed removal and password fallback. To test the reminder without waiting, stop the server and set `LastPasswordVerification` in the test account's passkey record to `2000-01-01T00:00:00Z`, then restart and log in with the passkey. Test remote devices with a trusted HTTPS certificate and a matching origin; the HTTP exception is for localhost development only.

## Legacy vaults

Legacy password-only vaults are no longer supported. If you still use them, stay on the latest [secrets-cli 7.x](https://github.com/jarmo/secrets-cli/releases) and [secrets-web 2.x](https://github.com/jarmo/secrets-web/releases). Back up and migrate all legacy vaults to user-only access with CLI 7.x before upgrading to CLI 8.x or web 3.x. See the [7.x migration guide](https://github.com/jarmo/secrets-cli/blob/v7.1.1/README.md#migrating-legacy-vaults). Existing user-only version-2 vaults do not need migration.

## Security and credential recovery

Search still matches secret names, values and exact IDs, but sends the search term in a CSRF-protected POST body instead of the URL. The vault page and search response include names and IDs only; opening a secret fetches its value individually using the existing authenticated tab and vault access checks. Closing its editor clears the displayed value and discards unsaved edits. This reduces incidental exposure in HTML and browser history, not the access granted to an authenticated user: the server still decrypts vaults in memory, and browser scripts with the session's privileges can fetch individual secrets. Disable request/response body logging in proxies and monitoring systems. Reload old tabs after an upgrade to pick up the new browser code.

A password change revokes sessions and passkeys but does not replace the identity private key. If that key, an old account file together with its password, or a usable passkey wrapper and PRF result may have leaked, use the [CLI credential compromise recovery procedure](https://github.com/jarmo/secrets-cli#credential-compromise-and-recovery). Rotate the actual exposed credentials at their issuing services. All vault members have equal privileges and can share or revoke access using the CLI; write access to accounts, vaults, synchronization peers and backups must be trusted. Version-2 vaults cannot detect malicious rollback.

The server necessarily holds unlocked identity keys and plaintext secrets in process memory. Run under a dedicated least-privilege service account, protect process inspection and debugging interfaces, disable core dumps and use encrypted swap or disable swap where practical. Protect backups, logs, service configuration and TLS keys; keep the OS and Go runtime patched. Go strings and browser-managed memory cannot reliably be erased on demand.

Passkey login is username-based and currently returns an allow-list of enrolled credential IDs and account-dependent PRF input before authentication. This permits account/passkey enumeration despite the existing rate limiter. Password timing mitigation does not eliminate every enumeration channel. Restrict network exposure if usernames are sensitive; do not treat passkey enrollment status as private. Discoverable-only login would require a compatibility and PRF migration design; existing passkeys are not changed by this update.

## Backups

Back up both vault files and user-account JSON files. Passkey sidecars are optional for password-based recovery. Losing every authorized user's usable unlock credentials or identity data means permanently losing access to the vaults.

## Development

On Windows, use a private NTFS account directory and run CLI and web under the same Windows account. See the [library Windows ACL policy](https://github.com/jarmo/secrets#security-and-backups).

`make test` runs Go tests and `go vet` as well as the browser JavaScript tests (Node.js is pinned in `.tool-versions`; no npm dependencies are needed). Use `make race` for the Go race detector (requires CGO and a supported native compiler/platform), and `make vulncheck` for the pinned Go vulnerability scanner (requires network access to the module proxy and vulnerability database). `make release` requires all these checks to succeed before publishing.

GitHub Actions runs tests, `go vet`, race-detector tests and `govulncheck` on pushes, pull requests and weekly. The workflow verifies the committed vendored dependency tree; when updating modules, run the usual `make` or `make test` and commit the regenerated vendor files. Dependabot proposes Go module and GitHub Actions updates; review them and regenerate vendor files if needed. CI has read-only repository permissions and does not publish releases.

Clone and test the project; Go embeds public assets and HTML templates directly in the executable. No asset generator or generated Go source is required:

```sh
git clone https://github.com/jarmo/secrets-web.git
cd secrets-web
make test
```

For an isolated development setup, create a local user and vault with the CLI:

```sh
export XDG_CONFIG_HOME="$(pwd)/tmp"
mkdir -p "$XDG_CONFIG_HOME"
secrets user-create dev
secrets user-activate dev
secrets initialize --vault dev
```

Enter `dev` when prompted for the vault owner username.

Install [fswatch](https://emcrisostomo.github.io/fswatch/) for automatic restarts, then run:

```sh
make dev
```

Open [http://localhost:8080](http://localhost:8080) and log in as `dev`. This HTTP address is for local development only; use HTTPS in deployments.

Build and install:

```sh
make
make install
```

Bump `VERSION` in `secrets-web.go`, commit the change, then run `make release`. The release script creates the GitHub tag automatically and fails if the tag already exists. Set `GITHUB_RELEASE_TOKEN` to a token with repository Contents write permission.

### Release verification

Release archives are accompanied by SHA-512 checksums. To check a downloaded archive, run the following command from the download directory, substituting the actual archive filename:

```sh
shasum -a 512 -c archive.zip.sha512
```

Checksums detect corruption but do not independently authenticate the publisher: an attacker able to replace both the archive and checksum can bypass this check. If you prefer not to trust prebuilt binaries, check out a trusted release tag or commit and build from source using the development instructions above. This still requires trusting the source, dependencies and build environment.
