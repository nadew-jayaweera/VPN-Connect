# VPN Connect: Build Plan for an AI Coding Agent

## 0.1 Product summary

VPN Connect is a Linux desktop application and command-line tool that makes connecting to proxy-based VPNs (VLESS, VMess, Trojan, Shadowsocks) simple. A user imports a connection link from the clipboard, a QR image, or text. They can edit it, keep several, connect, switch between them, and check the network with a ping and a speed test. It is a thin, safe manager around the `sing-box` engine.

**User type**: `"user"` (a Linux account listed in the helper's allowed users). A user can:
- import, view, edit, copy as link, and delete their own profiles;
- connect, disconnect, and switch profiles;
- run ping and speed tests;
- change their own settings and language (English or French);
- repair the network state.

---

## 0.2 STACK

- **Language & Toolchain**: Rust stable (pinned in `rust-toolchain.toml`), Cargo workspace.
- **Crates**:
  - `vpnc-core` (library)
  - `vpnc-cli` (binary `vpnconnect`)
  - `vpnc-helper` (binary `vpnconnecthelper`)
  - `vpnc-gui` (binary `vpnconnect-gui`)
  - `vpnc-testkit` (dev-only: fake engine, mock HTTP server, fakes)
- **Async runtime**: `tokio`
- **Errors**: `thiserror`
- **Serialization**: `serde`, `serde_json`
- **CLI parsing**: `clap`
- **Logging**: `tracing`
- **HTTP**: `reqwest` with SOCKS support
- **Storage**: `rusqlite` (bundled SQLite)
- **QR decoding**: `rxing` (or `rqrr` + `image`)
- **Clipboard**: `arboard`
- **GUI**: `gtk4` + `libadwaita`
- **i18n**: Fluent (`fluent-bundle`, `unic-langid`)
- **Test helpers**: `proptest`, `assert_cmd`, `tempfile`
- **Engine**: external `sing-box` (see Section A)
- **Package manager**: Cargo only. Install the `.deb` via `cargo-deb` (Prompt 23).
- **Testing layers**: unit; property tests (parsers); golden-file tests (engine config); integration tests with the fake engine; view-model tests (GUI); opt-in `root-tests` feature (real network namespaces); `xvfb` smoke tests (GUI).
- **Time**: stored as `INTEGER` Unix epoch milliseconds in UTC, produced through an injectable `Clock`. Durations in milliseconds. Throughput in megabits per second (Mbps, 1 Mbps = 1,000,000 bits per second) as `f64`. IDs are UUID v4 text, produced through an injectable `IdGen`.
- **Language and i18n**: English (`en`) and French (`fr`). Fluent files `locales/<lang>/main.ftl` embedded in the binaries.
- **Commands run by CI and by you**: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` (wrapped by `scripts/check.sh`).

---

## 0.3 GLOBAL RULES

1. **Single source of truth**: All business rules live in `vpnc-core`. `vpnc-cli`, `vpnc-gui` and `vpnc-helper` contain no business rules. They only call core. The helper reuses core's config builder, state types and protocol types.
2. **Critical invariant (absolute)**: After any disconnect, failed connect, engine crash, helper restart, application exit or kill, the host's routes, IP rules, DNS settings and firewall rules equal the snapshot taken before the connect. The state `connected` is reported only while the engine process is alive and a verification probe has succeeded within the last 30 seconds. If cleanup cannot be proven, the system must report `TEARDOWN_INCOMPLETE`, never `disconnected`. (Prompt 26 may add one explicit, user-enabled exception.)
3. **Permissions model**: User data is per OS user (XDG directories, directories 0700, files 0600). The helper authorizes every request by peer uid (`SO_PEERCRED`, the kernel-reported uid of the socket peer) against `/etc/vpnconnect/allowed_users`. Only one tunnel may exist on the host. Only the uid that started it (or root) may disconnect it. Any allowed uid may call `Status` and `Repair`. The GUI refuses to run as root.
4. **Concurrency and idempotency**: All connection state changes go through one `ConnectionManager` actor (a single task owning the state). Commands carry a `request_id` (UUID). A repeated `request_id` within 60 seconds returns the original result without re-executing. Connecting to the already-connected profile and disconnecting while disconnected both succeed as no-ops.
5. **Timeouts**: Every external operation has an explicit timeout (listed in 0.5). There are no unbounded waits.
6. **Child processes**: The engine is spawned only through `EngineRunner`, with an argument array (never a shell), in its own process group, stdin closed, output captured through the redactor. A pidfile is kept. Stop is SIGTERM, then 5 s, then SIGKILL. A drop guard kills the group.
7. **Profile snapshot**: A connect uses an immutable `ProfileSpec` snapshot taken at connect start. Editing a profile never changes a running session. The status shows `reconnect_required` instead.
8. **No hard deletes and audit trail**: Deleting a profile sets `deleted_at` and wipes its secret columns (the row and id remain). `audit_log` is append-only, enforced by database triggers. Session and test rows are never deleted in this plan.
9. **State-machine enforcement**: Connection state changes happen only through `try_transition(from, to, trigger)`, which implements the table in 0.5 and rejects everything else.
10. **External endpoints**: Probe, exit-IP and speed URLs must be https (exception: `127.0.0.1` only when the cargo feature `testkit` is on). Redirects ≤ 3, no cookies, response body cap 1 MiB for probes, User-Agent `vpnconnect/<version>`. A failure of an external endpoint never crashes the app and never leaks profile data.
11. **Privileged function and secrets**: The helper accepts typed requests only. It never accepts engine paths, arguments, environment, raw engine config or file paths from a client. The engine path comes from root-owned `/etc/vpnconnect/helper.toml` (absolute, owned by root, not group/world-writable). The helper builds the engine config itself. Secrets never appear in argv, logs, error params or `audit detail`. Engine config files are mode 0600 and deleted at teardown.
12. **Environment validation**: `env::validate(Role)` runs at startup and fails fast with typed errors. Fake or mock implementations exist only in `vpnc-testkit` and are never selected in production code paths. The helper ignores the `VPNC_ENGINE_PATH` environment override.
13. **Typed error contract**: Every fallible public function returns `Result<T, AppError>`. `AppError` has `code`, `params`, `retryable` and an internal `source`. The localized message key is `error.<code in lowercase>`. The exact list of error codes:
    - `VALIDATION_FAILED`
    - `STALE_EDIT`
    - `PROFILE_NOT_FOUND`
    - `PROFILE_DUPLICATE`
    - `LINK_UNSUPPORTED_SCHEME`
    - `LINK_MALFORMED`
    - `LINK_FIELD_INVALID`
    - `QR_NOT_FOUND`
    - `QR_DECODE_FAILED`
    - `CLIPBOARD_EMPTY`
    - `CLIPBOARD_UNAVAILABLE`
    - `SETTING_INVALID`
    - `STORAGE_ERROR`
    - `ENV_UNSUPPORTED`
    - `ENGINE_NOT_FOUND`
    - `ENGINE_VERSION_UNSUPPORTED`
    - `ENGINE_CONFIG_INVALID`
    - `ENGINE_START_FAILED`
    - `ENGINE_START_TIMEOUT`
    - `ENGINE_CRASHED`
    - `CONNECT_VERIFY_FAILED`
    - `BUSY`
    - `NOT_CONNECTED`
    - `SWITCH_FAILED`
    - `SWITCH_FAILED_ROLLED_BACK`
    - `TEARDOWN_INCOMPLETE`
    - `HELPER_NOT_INSTALLED`
    - `HELPER_UNREACHABLE`
    - `HELPER_UNAUTHORIZED`
    - `HELPER_PROTOCOL_MISMATCH`
    - `PRIVILEGE_REQUIRED`
    - `TEST_RUNNING`
    - `TEST_TIMEOUT`
    - `TEST_ABORTED_DISCONNECTED`
    - `PING_FAILED`
    - `SPEED_ENDPOINT_UNREACHABLE`
    - `SPEED_TEST_FAILED`
    - `PORTAL_UNAVAILABLE`
    - `INTERNAL`
    
    The CLI and GUI show only the localized message, never the raw cause.
14. **i18n**: There are no user-visible string literals in code. Keys are dotted lowercase. `en` is the source. `fr` must have an identical key set and identical placeholders. Language switches apply at runtime without restart. Logs and audit entries stay in English.
15. **Truthful results**: A test (ping or speed) result row is `ok = 1` only if it fully completed. Partial or cancelled runs are never stored as successes. The UI never shows a state that the manager has not reported.
16. **Logging and PII**: Server host, uuid, password, SNI, exit IP and probe credentials are sensitive. They are masked by `redact()` in all logs. Logs may contain profile ids, not profile names.
17. **Naming**: Use exactly the names in this document. Enum values are stored as lowercase `snake_case` text. Rust types are `UpperCamelCase`, functions `snake_case`. Settings keys and table/column names are as in 0.4 and 0.5.
18. **Protocol versioning**: The helper IPC (inter-process communication) protocol has `PROTOCOL_VERSION`. Unknown fields are ignored. A version mismatch returns `HELPER_PROTOCOL_MISMATCH`.
19. **Dependencies**: Boring and minimal. No telemetry or analytics ever. Unit tests never use the real network. Every new dependency is named in the final report.
20. **Tests ship with changes**: Every migration, rule and endpoint ships with tests in the same prompt. Each prompt also ships its own permission or failure tests.

---

## 0.4 DOMAIN MODEL

### Enums
*(Stored as lowercase text, enforced with CHECK constraints)*

- **`Protocol`**: `vless`, `vmess`, `trojan`, `shadowsocks`
- **`Transport`**: `tcp`, `ws`, `grpc`, `httpupgrade`
- **`Security`**: `none`, `tls`, `reality`
- **`ImportSource`**: `clipboard`, `qr`, `file`, `text`, `manual`
- **`ConnectionMode`**: `tun`, `proxy`
- **`ConnectionState`**: `disconnected`, `connecting`, `verifying`, `connected`, `disconnecting`, `switching`, `failed`
- **`EndReason`**: `user`, `switch`, `engine_crash`, `verify_failed`, `connect_failed`, `app_exit`, `helper_restart`
- **`TestKind`**: `ping`, `speed`
- **`Language`**: `en`, `fr`
- **`AuditEvent`**: `profile_imported`, `profile_created`, `profile_updated`, `profile_deleted`, `connect_requested`, `connected`, `connect_failed`, `disconnect_requested`, `disconnected`, `switch_started`, `switch_rolled_back`, `switch_failed`, `engine_crashed`, `teardown_incomplete`, `repair_run`, `setting_changed`, `test_run`, `helper_installed`, `helper_uninstalled`

### Tables
*(Database file `vpnconnect.db`, schema version in `PRAGMA user_version`)*

- **`profile`**:
  - `id` TEXT PK (UUID)
  - `name` TEXT NOT NULL, 1..100 chars
  - `protocol` Protocol NOT NULL
  - `host` TEXT NOT NULL
  - `port` INTEGER NOT NULL, 1..65535
  - `user_id` TEXT NULL (UUID, vless/vmess)
  - `password` TEXT NULL (trojan/shadowsocks)
  - `ss_method` TEXT NULL
  - `vmess_security` TEXT NULL (`auto`, `aes-128-gcm`, `chacha20-poly1305`, `none`)
  - `flow` TEXT NULL
  - `transport` Transport NOT NULL DEFAULT `tcp`
  - `transport_host` TEXT NULL
  - `transport_path` TEXT NULL
  - `grpc_service_name` TEXT NULL
  - `security` Security NOT NULL DEFAULT `none`
  - `sni` TEXT NULL
  - `alpn` TEXT NULL (comma list)
  - `fingerprint` TEXT NULL
  - `allow_insecure` INTEGER NOT NULL DEFAULT 0
  - `reality_public_key` TEXT NULL
  - `reality_short_id` TEXT NULL
  - `dedupe_key` TEXT NOT NULL (SHA-256 hex, computed by core)
  - `sort_order` INTEGER NOT NULL
  - `import_source` ImportSource NOT NULL
  - `created_at`, `updated_at` INTEGER NOT NULL
  - `last_connected_at` INTEGER NULL
  - `deleted_at` INTEGER NULL
  - *Constraint*: Unique index on `dedupe_key WHERE deleted_at IS NULL`
- **`setting`**:
  - `key` TEXT PK
  - `value` TEXT NOT NULL
  - `updated_at` INTEGER NOT NULL
- **`connection_session`**:
  - `id` TEXT PK
  - `profile_id` FK
  - `mode` ConnectionMode
  - `started_at` INTEGER NOT NULL
  - `verified_at` INTEGER NULL
  - `ended_at` INTEGER NULL
  - `end_reason` EndReason NULL
  - `error_code` TEXT NULL
  - `exit_ip` TEXT NULL
  - `spec_hash` TEXT
- **`test_result`**:
  - `id` TEXT PK
  - `session_id` NULL FK
  - `kind` TestKind
  - `started_at` INTEGER NOT NULL
  - `finished_at` INTEGER NOT NULL
  - `through_tunnel` INTEGER
  - `ok` INTEGER
  - `error_code` TEXT NULL
  - `ping_median_ms` REAL NULL
  - `ping_min_ms` REAL NULL
  - `ping_max_ms` REAL NULL
  - `ping_loss_percent` REAL NULL
  - `download_mbps` REAL NULL
  - `upload_mbps` REAL NULL
  - `bytes_transferred` INTEGER NULL
- **`audit_log`**:
  - `id` INTEGER PK AUTOINCREMENT
  - `at` INTEGER NOT NULL
  - `event` AuditEvent
  - `profile_id` NULL
  - `session_id` NULL
  - `outcome` (`ok`|`error`)
  - `error_code` TEXT NULL
  - `detail` TEXT NULL (never sensitive)
  - *Constraint*: `UPDATE` and `DELETE` are blocked by triggers
- **Optional (Prompt 24 only)**:
  - Table `subscription` (`id`, `name`, `url`, `last_fetched_at`, `last_error_code`, `created_at`, `updated_at`, `deleted_at`)
  - Column `profile.subscription_id` NULL FK

### Non-table types (canonical names)

- **`ProfileSpec`**: all profile fields except `id` and bookkeeping. `Profile` is a `ProfileSpec` plus `id` and bookkeeping.
- **`ConnectionStatus`**: `state`, `profile_id`, `mode`, `session_id`, `since`, `last_error` (optional), `reconnect_required`, `exit_ip`, `exit_ip_unchanged`.
- **`ImportReport`**: list of `ImportItem` (`line`, `outcome` `imported`|`duplicate`|`failed`, `profile_id`, `duplicate_of`, `error_code`).
- **`TestResult`**: the Rust mirror of `test_result`.
- **Helper IPC**: `HelperRequest` (commands `Hello`, `Status`, `Connect`, `Disconnect`, `Repair`, `Subscribe`), `HelperResponse`, `HelperEvent`, `PROTOCOL_VERSION`.
- **Traits**: `TunnelBackend`, `Verifier`, `NetworkGuard`, `Clipboard`, `Clock`, `IdGen`.
- **Structs and services**: `ConnectionManager`, `EngineRunner`, `EngineProcess`, `EngineConfig`, `ProbeClient`, `TestRunner`, `LocalProxyBackend`, `HelperBackend`, `HelperClient`, `ProbeVerifier`, `LinuxNetworkGuard`.
- **Repositories**: `ProfileRepo`, `SettingsRepo`, `AuditRepo`, `SessionRepo`, `TestResultRepo`.

---

## 0.5 BUSINESS RULES

### Settings
*(Table `setting`; invalid value gives `SETTING_INVALID`)*

| Key | Default | Validation |
| :--- | :--- | :--- |
| `language` | from `LANG` (`fr*` gives `fr`, else `en`) | `en`, `fr` |
| `connection_mode` | `tun` | `tun`, `proxy` |
| `proxy_port` | `2080` | `1024..65535` |
| `probe_url` | `https://www.gstatic.com/generate_204` | https URL |
| `probe_fallback_url` | `https://cp.cloudflare.com/generate_204` | https URL |
| `exit_ip_enabled` | `true` | boolean |
| `exit_ip_url` | `https://api.ipify.org` | https URL |
| `auto_ping_after_connect` | `true` | boolean |
| `speed_download_url` | `https://speed.cloudflare.com/__down?bytes=100000000` | https URL |
| `speed_upload_url` | `https://speed.cloudflare.com/__up` | https URL |
| `speed_data_cap_mib` | `200` | `10..1000` |
| `rollback_on_switch_failure` | `true` | boolean |
| `last_profile_id` | `none` | existing profile id |

---

### Link parsing
*(All schemes: input trimmed; fragment percent-decoded becomes `name`, trimmed and cut to 100 chars; an empty name becomes `host:port`)*

- **`vless`**: `vless://<uuid>@<host>:<port>?<params>#<name>`
  - The `uuid` is any RFC 4122 UUID.
  - The `host` is a domain, IPv4, or `[IPv6]`.
  - Parameters:
    - `type` is `tcp` (default), `ws`, `grpc` or `httpupgrade`. Any other value gives `LINK_FIELD_INVALID` with field `type`.
    - `security` is `none` (default), `tls` or `reality`.
    - `encryption` must be `none` or absent.
    - `sni`, `fp`, `alpn` (comma list), `flow`, `pbk`, `sid`, `path` (percent-decoded), `host`, `serviceName`, `allowInsecure` (0 or 1).
    - `flow` is empty or `xtls-rprx-vision`, and only valid with `tcp` transport and `tls` or `reality`.
    - Reality requires `pbk` (43 chars base64url), `sni`, and `sid` (hex, even length, 0..16 chars). `fp` defaults to `chrome` for reality.
- **`vmess`**: `vmess://` + base64 of JSON (standard or URL-safe base64, padding optional).
  - Keys: `v`, `ps`, `add`, `port` (string or number), `id`, `aid`, `scy` (default `auto`), `net`, `host`, `path`, `tls`, `sni`, `alpn`, `fp`.
  - `aid` must be 0 or absent, otherwise `LINK_FIELD_INVALID`.
  - `net` must be a supported transport.
- **`trojan`**: `trojan://<password>@host:port?...#name`
  - The password is percent-decoded and non-empty.
  - `security` defaults to `tls`.
  - Other parameters as for `vless`.
- **`shadowsocks`**:
  - SIP002 (`ss://base64url(method:password)@host:port#name` or percent-encoded `method:password`) and legacy `ss://base64(method:password@host:port)#name`.
  - Allowed methods: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`.
  - A `plugin` parameter gives `LINK_FIELD_INVALID`.
- Any other scheme gives `LINK_UNSUPPORTED_SCHEME`. Unparsable text gives `LINK_MALFORMED`.
- `serialize(parse(x))` must round-trip to an equal `ProfileSpec`.

---

### Profile validation
*(`VALIDATION_FAILED` with params `field`, `reason`)*

- `host`: 1..253 chars, no whitespace.
- `port`: 1..65535.
- `name`: 1..100 chars.
- `user_id`: required for `vless`/`vmess` and must be a UUID.
- `password`: required for `trojan`/`shadowsocks`.
- `ss_method`: required for `shadowsocks` and must be in the allowed list.
- `flow`: only with `tcp` and `tls`/`reality`.
- Reality fields as above.
- `allow_insecure`: only with `tls`.
- `transport_path`: must start with `/`.
- Fields that do not apply to the chosen protocol, transport or security must be NULL.

---

### Deduplication
- `dedupe_key` = SHA-256 of (`protocol`, lowercase `host`, `port`, `user_id` or `password`, `transport`, `transport_path`, `security`, `sni`).
- A second create with the same key gives `PROFILE_DUPLICATE` (param `duplicate_of`).
- Import turns that into outcome `duplicate`.
- A soft-deleted profile does not block re-creation.

---

### Import
- Text is split on whitespace and newlines. Tokens that start with a scheme followed by `://` are parsed. Other tokens are reported as failed with `LINK_MALFORMED`.
- Items are independent. One failure never blocks the rest.
- Text over 1 MiB or more than 500 links gives `VALIDATION_FAILED` before anything is imported.
- QR image formats: `png`, `jpeg`, `webp`, `gif`, at most 10 MiB. All QR codes in the image are decoded. None found gives `QR_NOT_FOUND`. Unreadable image gives `QR_DECODE_FAILED`.
- Clipboard: text is tried first, then image. Empty gives `CLIPBOARD_EMPTY`. No clipboard access gives `CLIPBOARD_UNAVAILABLE`.

---

### Edit
- `update(id, spec, expected_updated_at)` validates the whole spec and is atomic.
- A changed `updated_at` gives `STALE_EDIT`.
- Editing the active profile is allowed. The status then has `reconnect_required = true` until the next connect.
- Deleting the active profile (state not `disconnected` or `failed`) is refused with `BUSY`.

---

### Engine config
*(Builder in core)*

- **Outbounds**: `proxy` (from the spec) and `direct`.
- **Inbounds**:
  - `probe`: mixed SOCKS/HTTP on `127.0.0.1`, random port, random per-session username and password, always routed to `proxy`.
  - In `proxy` mode also `user`: mixed on `127.0.0.1:proxy_port`, no auth.
  - In `tun` mode a TUN inbound named `vpnc0` with IPv4 and IPv6 addresses, autoroute on.
  - Nothing listens on a non-loopback address.
- **Routing**: loopback and private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7`) go `direct`. Everything else goes `proxy`.
- **DNS**: queries go through the tunnel, except resolving the proxy server's own hostname, which uses a direct resolver.
- **Log level**: `warn`.
- An unsupported combination gives `ENGINE_CONFIG_INVALID`.

---

### Timeouts

| Operation | Limit |
| :--- | :--- |
| Engine readiness | 15 s |
| Verification | 3 attempts × 3 s, 1 s apart |
| Watchdog | every 30 s |
| Stop | SIGTERM, 5 s, SIGKILL, 5 s |
| Helper connect / request | 2 s / 10 s |
| `request_id` replay window | 60 s |
| Pre-connect exit-IP fetch | 3 s |

---

### Connect flow

- Preflight (engine present and version OK, helper present when mode is `tun`, storage OK). A preflight error moves the state to `failed` with that error.
- Snapshot the `ProfileSpec`, then start the engine.
- Ready means the probe port accepts a TCP connection (in `tun` mode also: the TUN interface exists).
- Then verify. Success means `probe_url` or `probe_fallback_url` returns HTTP 200 or 204 through the probe inbound.
- If `exit_ip_enabled`, fetch the exit IP through the probe inbound. A failure here does not fail verification.
- The pre-connect direct exit IP is fetched best effort. If it equals the tunnel exit IP, set `exit_ip_unchanged = true` (a warning only).
- Every failure path runs teardown before entering `failed`.

---

### Watchdog

- While `connected`, one verification attempt every 30 s.
- Three consecutive failures give `failed` with `CONNECT_VERIFY_FAILED`, with teardown and `end_reason = verify_failed`.
- Engine exit gives immediately `failed` with `ENGINE_CRASHED` and `end_reason = engine_crash`.

---

### Teardown

- Stop the engine, remove the config and state files, then verify the network equals the snapshot (`NetworkGuard::diff` is empty).
- If not, try to restore, then diff again.
- If still different, state `failed` with `TEARDOWN_INCOMPLETE`.
- Repair reruns cleanup and restore and, on success, moves `failed` to `disconnected`.

---

### Switching

1. Fully tear down the old connection (state `switching`).
2. Start and verify the new profile.
3. On any failure: if `rollback_on_switch_failure` and an old profile exists, start and verify the old one. The result is `connected` (old profile) with `last_error = SWITCH_FAILED_ROLLED_BACK`.
4. If rollback is off or also fails: `failed` with `SWITCH_FAILED`, network clean.

- Switching to the same profile is a no-op.
- Switching from `failed` is a plain connect.

---

### Connection state table

| From | To | Who triggers it |
| :--- | :--- | :--- |
| `disconnected` | `connecting` | user (connect) |
| `connecting` | `verifying` | system (engine ready) |
| `connecting` | `failed` | system (preflight error, start error, or 15 s timeout) |
| `connecting` | `disconnecting` | user (disconnect = cancel) |
| `verifying` | `connected` | system (verification ok) |
| `verifying` | `failed` | system (3 attempts failed) |
| `verifying` | `disconnecting` | user (disconnect = cancel) |
| `connected` | `disconnecting` | user |
| `connected` | `failed` | system (engine crash or watchdog) |
| `connected` | `switching` | user (select another profile) |
| `disconnecting` | `disconnected` | system (teardown verified) |
| `disconnecting` | `failed` | system (`TEARDOWN_INCOMPLETE`) |
| `switching` | `connected` | system (new verified, or rollback verified) |
| `switching` | `failed` | system |
| `failed` | `connecting` | user (connect) |
| `failed` | `disconnected` | user (dismiss) or system (repair succeeded) |

---

### Busy rules

- `connect` during `connecting`, `verifying`, `disconnecting` or `switching` gives `BUSY`.
- `disconnect` during `connecting` or `verifying` cancels.
- `disconnect` during `switching` gives `BUSY`.
- `disconnect` while `disconnected` is a no-op success.

---

### Ping test

- Target is the host of `probe_url`.
- Through the probe inbound when connected (`through_tunnel = 1`), direct otherwise (`through_tunnel = 0`).
- One warm-up request (discarded), then 5 samples, 500 ms apart, 3 s timeout each.
- A sample is the time from sending an HTTP/1.1 HEAD request to receiving the status line on an established connection.
- Report median, min, max over successful samples and `ping_loss_percent = timeouts ÷ 5 × 100`.
- All samples failed gives `ok = 0` with `PING_FAILED`.
- A test that requires the tunnel (`require_tunnel`) while not connected gives `NOT_CONNECTED`.
- If `auto_ping_after_connect` is true, one ping runs automatically when the state becomes `connected`. Its failure never changes the connection state.

---

### Speed test

- Download then upload. Each direction runs 4 parallel streams for a fixed 8 s window.
- The first 1 s is warm-up and is not counted. `Mbps = (bytes counted after warm-up × 8) ÷ (window seconds − 1) ÷ 1,000,000`.
- Stop early if total bytes reach `speed_data_cap_mib` (the last chunk may overshoot by at most one chunk). Overall hard limit 30 s gives `TEST_TIMEOUT`.
- Cannot connect or gets HTTP ≥ 400 at start gives `SPEED_ENDPOINT_UNREACHABLE`.
- Stream errors mid-test or zero bytes gives `SPEED_TEST_FAILED`.
- Directions are independent. `ok = both succeeded`. A failed direction stores NULL for its value.
- The connection dropping during a test gives `TEST_ABORTED_DISCONNECTED`.
- Only one test (ping or speed) runs at a time, otherwise `TEST_RUNNING`. Cancel is allowed at any time.

---

## 0.6 PERMISSIONS

- **`user` (OS user)**: reads and changes only their own profiles, settings, sessions and results (separate data directory per OS user). May call helper `Hello`, `Status`, `Connect`, `Repair` if their uid is in `allowed_users`. May `Disconnect` only a tunnel their uid started.
- **`root`**: always allowed on the helper. Never runs the GUI.
- **Never**: read another user's data; send engine paths, arguments, environment or raw config to the helper; reach the probe inbound without credentials; change `allowed_users` or `helper.toml` except through the root installer commands.
- A uid not in `allowed_users` gets `HELPER_UNAUTHORIZED` on every command.

---

## 0.7 OUT OF SCOPE

- Windows, macOS, mobile; accounts, cloud sync, payments; running a VPN server; split tunneling and per-app proxying; auto-reconnect; bundling or downloading the engine; auto-update; telemetry; implementing protocols ourselves; webcam and screen QR scan, subscriptions, system proxy toggle, kill switch, Hysteria2, tray and autostart (all optional, Phase 7 only); themes and custom icons.

---

## 0.8 WORKING STYLE

- Read this whole context first. Do one prompt per session.
- Plan briefly in a few lines, then make small commits.
- Run `scripts/check.sh` (and any prompt-specific tests) before reporting. Never report success on failing tests.
- Prefer boring, explicit code. Add no dependency without naming it in the report.
- Stop on any conflict with this document, an earlier prompt, or reality. Describe it, propose a resolution, and wait.
- Never write secrets to logs, files, argv, errors or audit rows. Never log PII (see rule 16).
- Final report format: (1) what you built, (2) what you skipped and why, (3) test results (commands and pass counts), (4) spec conflicts.
