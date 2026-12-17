# Orbitport: Context

Deep-dive context for contributors and AI tooling. The user-facing entrypoint is [`README.md`](README.md); a flat repo map is [`llms.txt`](llms.txt). This document is the single source of truth for env-var reference and internal architecture detail.

## Architecture

The project is split across two languages. A **Rust gateway** terminates HTTP and JSON-RPC at the edge, authenticates each request through the auth plugin, applies per-token rate limiting, holds credits through the account plugin, and fans out to a set of **Go plugins** over gRPC. Plugins are separate processes that wrap an upstream (OpenBao, Auth0, the dashboard backend) or coordinate work across several (threshold DKG over a group of OpenBao nodes).

The gateway is a [Warp](https://github.com/seanmonstar/warp) + [Tonic](https://github.com/hyperium/tonic) server. At startup it waits on the gRPC health check of the `auth` and `kms` plugins, plus `account` and `patissuer` when configured and `threshold` when `ORBITPORT_THRESHOLD_ENABLED=true`, retrying with exponential backoff capped at 60 s, so a half-started stack never serves requests. Once live it listens on HTTP `8080` (`POST /api/v1/rpc` and `/healthz`) and Prometheus metrics on `9100`. When a patissuer plugin is configured it also opens an internal listener on `8081` for `POST /internal/pat/issue`.

Customer requests authenticate with Personal Access Tokens only. Auth0 tokens are accepted only as service-to-service tokens on the internal PAT issuance route. KMS tenancy is taken from the account plugin's `Hold` response, never from the token.

All plugins share a single `op-plugin` binary that dispatches to the right implementation based on the `ORBITPORT_PLUGIN` env var, which is how one Docker image ends up running six different services in the dev compose stack. Plugin-to-plugin discovery is env-var driven (`ORBITPORT_AUTH_PATISSUER_PLUGIN`, `ORBITPORT_JWKS_PATISSUER_PLUGIN`), and every plugin exports its own Prometheus metrics on port `9000` and a gRPC health service. Both binaries accept a `healthcheck` argument that probes their own listener, which is what the compose healthchecks run.

Protobuf definitions live at the top-level [`proto/`](proto/) directory, split into `proto/services/` (external contracts the gateway exposes to clients over JSON-RPC: `kms.proto`, `threshold.proto`) and `proto/plugins/` (internal gRPC contracts between gateway and plugins). Rust bindings are generated at build time via `tonic-prost-build` and `prost-build`; Go bindings are checked in under `plugins/proto/plugins/`.

## Repository layout

```
Cargo.toml / Cargo.lock      Rust workspace and shared dependency lockfile
crates/kms-api/             Public KMS types, schemas, capabilities and pure validation
crates/mcp-core/            Shared MCP tool registry, visibility and protocol dispatch
mcp/                        Local stdio MCP executable, calls gateway JSON-RPC with PAT
gateway/                    Rust HTTP + JSON-RPC server (Warp + Tonic)
  src/bin/gateway.rs        Entrypoint, CLI/env arguments, plugin health wait
  src/server.rs             Public and internal listeners, route wiring
  src/auth.rs               Internal PAT issuance route
  src/services/             JSON-RPC layer (jrpc, kms, threshold)
  src/plugins.rs            Plugin catalog / gRPC client wiring
  src/filters.rs            Auth, per-token rate limiter, account hold/settle/release
  src/metrics.rs            Prometheus metrics
  src/logging.rs            Tracing setup
  tests/                    Route-level tests and e2e_* suites

plugins/                    Go gRPC plugin services
  cmd/plugin/               Plugin dispatcher binary (selects via ORBITPORT_PLUGIN)
  pkg/plugin/               Plugin implementations (see below)
  pkg/core/                 Shared plugin config, gRPC and metrics listeners
  pkg/core/health/          gRPC health server and client
  internal/openbao/         OpenBao HTTP client shared by kms and threshold
  proto/plugins/            Generated Go code for internal plugin protos
  scripts/protoc.sh         Go protobuf generation script

proto/                      Protobuf source of truth
  services/                 External gateway services (kms, threshold)
  plugins/                  Internal plugin RPCs (account, auth, kms, patissuer, threshold)

docker/openbao/             OpenBao bootstrap, plugin build scripts and proxy configs for compose
examples/                   KMS demo scripts that call the gateway with a PAT
docs/                       Design notes, roadmap and dev guide
swagger.yaml                OpenAPI description of the public API

docker-compose.yaml         KMS-only stack with the real auth (PAT) and account plugins
dev.docker-compose.yaml     Dev stack (authnoop + accountnoop, three OpenBao nodes, no external credentials)
dev.threshold-groups.env    Threshold group topology loaded by the dev stack gateway
local-account.compose.yaml  Overlay: real auth and account plugins against a host-run dashboard
local-pat.compose.yaml      Overlay: real auth plugin with PAT verification enabled
```

## Plugins

| Plugin | Role | Notes |
| --- | --- | --- |
| [`auth`](plugins/pkg/plugin/auth/README.md) | PAT-only customer validation; Auth0 for internal service tokens | Customer requests are rejected without PAT configuration |
| [`authnoop`](plugins/pkg/plugin/authnoop/README.md) | Dev-only noop auth that accepts every token | Used in `dev.docker-compose.yaml` |
| [`kms`](plugins/pkg/plugin/kms/README.md) | Multi-tenant Key Management Service (encrypt / decrypt / sign / rotate / key-store) backed by OpenBao | Wraps Transit, Ethereum, PQC, and KV-v2 key-store engines |
| [`threshold`](plugins/pkg/plugin/threshold/) | Coordinates threshold DKG across a group of OpenBao nodes | Group members arrive per request from the gateway's `ORBITPORT_THRESHOLD_GROUPS` |
| [`account`](plugins/pkg/plugin/account/README.md) | Per-request credit gating against the dashboard backend account service | Holds credits before serving compute; settles on success, releases on failure |
| [`accountnoop`](plugins/pkg/plugin/accountnoop/) | Dev-only noop account plugin that grants every hold and charges nothing | Pins KMS tenancy to one configured value; used in `dev.docker-compose.yaml` |
| [`patissuer`](plugins/pkg/plugin/patissuer/README.md) | Mints Personal Access Tokens (ES256 JWS) and serves the key set over gRPC | Key custody behind a signer seam: local P-256 key or OpenBao Transit |
| [`jwks`](plugins/pkg/plugin/jwks/README.md) | Publishes the issuer's public keys at `GET /.well-known/jwks.json` | Serves HTTP rather than gRPC; holds no key material |

## Configuration

Plugin and gateway settings are prefixed `ORBITPORT_`. The gateway loads `.env` and then `.gateway.env` if present; a plugin loads `.env` from its working directory, or the file passed as `-e <path>`. [`.example.env`](.example.env) tracks the settings `docker-compose.yaml` needs; the tables below list every knob the binaries actually read, so this file is the place to look when changing a default or adding a new variable. In the Default column, `required` means startup fails without it and `unset` means optional with no default.

### Gateway

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_HTTP_PORT` | `8080` | HTTP server port |
| `ORBITPORT_INTERNAL_PORT` | `8081` | Internal PAT issuance listener; never publish through a public load balancer or Ingress |
| `ORBITPORT_METRICS_PORT` | `9100` | Prometheus metrics port |
| `ORBITPORT_AUTH_PLUGIN` | required | gRPC URL of the auth plugin |
| `ORBITPORT_KMS_PLUGIN` | required | gRPC URL of the KMS plugin |
| `ORBITPORT_THRESHOLD_ENABLED` | `false` | Serves `kms_threshold.*` and waits for the threshold plugin at startup. Needs a build with the `kms_threshold` feature (off by default; the dev stack turns it on); any other build refuses startup when this is `true` |
| `ORBITPORT_THRESHOLD_PLUGIN` | empty | gRPC URL of the threshold plugin. Required when `ORBITPORT_THRESHOLD_ENABLED=true`, ignored otherwise |
| `ORBITPORT_THRESHOLD_GROUPS` | empty | JSON object mapping a group name to `threshold` and `participants` (`node_id`, `party_index`, `openbao_url`, `mount`). Read only when `ORBITPORT_THRESHOLD_ENABLED=true`; empty means no groups, invalid JSON or topology refuses startup |
| `ORBITPORT_ACCOUNT_PLUGIN` | unset | gRPC URL of the account plugin, required for customer requests. Hold resolves tenancy and credits; settle commits success and release refunds downstream failure. Unset fails customer calls closed with HTTP 503. |
| `ORBITPORT_PATISSUER_PLUGIN` | unset | gRPC URL of the patissuer plugin. When set, mounts `POST /internal/pat/issue` on the internal listener; startup is refused if it is set without `ORBITPORT_ACCOUNT_PLUGIN`. The key set is published by the jwks plugin |
| `ORBITPORT_RATE_LIMIT` | `40` | Max requests per token per window |
| `ORBITPORT_RATE_LIMIT_WINDOW` | `10` | Rate-limit window in seconds (default ≈ 4 req/s per token) |
| `ORBITPORT_RPC_BODY_MAX_BYTES` | `65536` | Max JSON-RPC request body size |
| `RUST_LOG` | unset | Log filter directives (standard `tracing` env filter). The `RUST_LOG*` variables are read before `.env` loads, so set them in the process environment |
| `RUST_LOG_FORMAT` | unset | `json` switches log output to JSON |
| `RUST_LOG_FILE` | unset | Path of a daily-rolled log file; unset logs to stdout |
| `RUST_LOG_SPAN_EVENTS` | unset | Comma-separated span events to log: `new`, `enter`, `exit`, `close`, `active`, `full` |

### Local MCP Executable

`kms-mcp` runs on the user's machine over stdio and sends tool calls to
`/api/v1/rpc`. There is no hosted `/mcp` route in this release. Protocol requests
are local and free. Sensitive tools require explicit `--allow` opt-ins; these
protect against prompt injection and are not PAT authorization scopes.

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_PAT` | required | PAT sent to the gateway; never accepted as a command-line argument |
| `ORBITPORT_URL` | `https://op.spacecomputer.io` | Gateway base URL; HTTPS required except loopback development |

The optional `mcp/scripts/kms-mcp-from-file.sh` launcher reads a PAT file into
`ORBITPORT_PAT`. Its `ORBITPORT_PAT_FILE` and `KMS_MCP_BIN` settings default to
`$HOME/.config/spacecomputer-kms/prod.pat` and `$HOME/.local/bin/kms-mcp`.
These are launcher settings, not native Rust CLI options. The advertised MCP
server identity is `spacecomputer-kms`. See [client setup](mcp/CLIENT_SETUP.md)
for the four supported client configuration examples and manual stdio tests.

Public Rust KMS bindings are generated in `orbitport-kms-api` and re-exported by
the gateway. Plugin gRPC bindings and execution remain gateway-owned. JSON
precision and PascalCase fields are preserved. Manual API calls and MCP use
the same PAT-only customer authentication; internal Auth0 service tokens
remain separate. KMS tenancy always comes from the account Hold response.
The root lockfile and workspace are used by all Rust builds, including Docker.
See [local MCP documentation](mcp/README.md) for tools and configuration.

### Plugin dispatcher

Applies to every `op-plugin` container regardless of which plugin it dispatches to:

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_PLUGIN` | `aptosorbital` | Which plugin this binary runs: `auth`, `authnoop`, `account`, `accountnoop`, `kms`, `threshold`, `patissuer` or `jwks`. Always set it; the built-in default registers no service and an unknown name panics |
| `ORBITPORT_GRPC_PORT` | `50001` | gRPC listen port (plugin service and health check) |
| `ORBITPORT_METRICS_PORT` | `9000` | Prometheus metrics port |
| `GOLOG_LOG_LEVEL` | unset | Log level, read by the `go-log` library; the compose files set `debug` |

### Plugin: `auth`

| Env var | Required | Purpose |
| --- | --- | --- |
| `ORBITPORT_AUTH0_DOMAIN` | yes | Auth0 tenant domain for internal service-token validation |
| `ORBITPORT_AUTH0_AUDIENCE` | yes | Expected `aud` for internal Auth0 service tokens; default audience for PATs |

`ORBITPORT_AUTH_PAT_ISS` and `ORBITPORT_AUTH_PATISSUER_PLUGIN` are both required to accept customer
requests. Partial PAT configuration refuses startup; with all PAT settings
unset, the plugin starts but rejects every customer token. There is no Auth0
customer fallback. Auth0 tokens remain valid only for internal service routes:

| Env var | Required | Purpose |
| --- | --- | --- |
| `ORBITPORT_AUTH_PAT_ISS` | for customer requests | Expected `iss` of self-issued PATs; tokens with any other issuer are rejected on the customer API |
| `ORBITPORT_AUTH_PAT_AUDIENCE` | no | Expected `aud` for PATs (defaults to `ORBITPORT_AUTH0_AUDIENCE`) |
| `ORBITPORT_AUTH_PATISSUER_PLUGIN` | for customer requests | gRPC address of the patissuer plugin, the source of the JWKS (5-min cache, refetch on unknown kid) |

Optional service-token authorization for the internal PAT issuance listener:

| Env var | Required | Purpose |
| --- | --- | --- |
| `ORBITPORT_AUTH_SERVICE_CLIENT_IDS` | no | Comma-separated allowlist of Auth0 M2M client IDs allowed to mint PATs. The token must target `ORBITPORT_AUTH0_AUDIENCE`, carry `gty=client-credentials`, include `pat:issue`, and have an expiry. Empty authorizes no clients. |

`authnoop` takes no configuration.

### Plugin: `patissuer`

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_PATISSUER_ISS` | required | `iss` claim stamped into every PAT |
| `ORBITPORT_PATISSUER_AUD` | required | `aud` claim |
| `ORBITPORT_PATISSUER_SIGNER` | `local` | Key custody: `local` (in-process EC P-256) or `transit` (OpenBao Transit via the proxy) |
| `ORBITPORT_PATISSUER_LOCAL_KEY_PEM` | unset | PEM EC P-256 private key for the local signer. Empty = ephemeral key generated at startup (dev only: restarts invalidate all outstanding PATs) |
| `ORBITPORT_PATISSUER_MAX_TTL_DAYS` | `370` | Ceiling on requested `expires_at` (backstop; the dashboard enforces the product cap) |
| `ORBITPORT_PATISSUER_OPENBAO_PROXY_URL` | unset | HTTP base URL of the OpenBao proxy (required for `transit`). The proxy owns auth: the plugin never holds OpenBao credentials, same contract as the KMS plugin |
| `ORBITPORT_PATISSUER_TRANSIT_MOUNT` | `transit` | Transit secrets engine mount path |
| `ORBITPORT_PATISSUER_TRANSIT_KEY` | `pat-signing` | Signing key name; `kid` = the Transit key version, rotation is a key-rotate away |
| `ORBITPORT_PATISSUER_TIMEOUT_SECS` | `10` | HTTP timeout per OpenBao request |

### Plugin: `jwks`

Publishes the issuer's public keys at `GET /.well-known/jwks.json`. Serves HTTP
rather than gRPC and holds no key material. See
`plugins/pkg/plugin/jwks/README.md`.

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_JWKS_PATISSUER_PLUGIN` | required | gRPC address of the patissuer plugin |
| `ORBITPORT_JWKS_HTTP_PORT` | `8080` | Public listener serving the key set |
| `ORBITPORT_JWKS_CACHE_TTL_SECS` | `60` | Bounds how often an anonymous request reaches the issuer |
| `ORBITPORT_JWKS_TIMEOUT_SECS` | `5` | Bounds a single `GetJwks` call |

### Plugin: `kms`

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_KMS_OPENBAO_PROXY_URL` | required | HTTP base URL of the OpenBao proxy |
| `ORBITPORT_KMS_TRANSIT_MOUNT` | `transit` | Mount path of OpenBao's Transit Secrets Engine |
| `ORBITPORT_KMS_ETHEREUM_MOUNT` | `ethereum` | Mount path of the Ethereum Secrets Engine |
| `ORBITPORT_KMS_PQC_MOUNT` | `pqc` | Mount path of the PQC Secrets Engine |
| `ORBITPORT_KMS_KV_MOUNT` | `secret` | KV v2 mount used to persist key metadata |
| `ORBITPORT_KMS_KEY_STORE_MOUNT` | `key-store` | KV v2 mount used by KMS key-store put/get/delete storage |
| `ORBITPORT_KMS_KEY_STORE_CEDAR_POLICY_PATH` | unset | Cedar policy document loaded for key-store authorization; compose mounts the default owner policy at `/etc/orbitport/kms/key_store_default.cedar`; Kubernetes deployments should provide it through a ConfigMap. Unset loads no policy, and Cedar denies by default, so every key-store request is refused |
| `ORBITPORT_KMS_TIMEOUT_SECS` | `10` | HTTP timeout per OpenBao request |
| `ORBITPORT_KMS_LIST_KEYS_DEFAULT_LIMIT` | `100` | Page size when ListKeys omits Limit, must be 1-1000 and no greater than the configured maximum |
| `ORBITPORT_KMS_LIST_KEYS_MAX_LIMIT` | `1000` | Maximum ListKeys page size for this deployment, must be 1-1000 |
| `ORBITPORT_KMS_DEFAULT_DELETION_WINDOW_DAYS` | `30` | Deletion window when ScheduleKeyDeletion omits PendingWindowInDays, must be 7-30 days |
| `ORBITPORT_KMS_DELETION_SWEEP_INTERVAL` | `1h` | Background Transit deletion interval, `0` disables sweeps |

### Plugin: `threshold`

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_THRESHOLD_SESSION_SECRET` | required | HMAC key from which the DKG coordinator derives per-session bootstrap seeds |
| `ORBITPORT_THRESHOLD_TIMEOUT_SECS` | `30` | Deadline for one `CoordinateDkg` call and HTTP timeout per OpenBao request. The gateway applies its own 10 s request timeout regardless |
| `ORBITPORT_THRESHOLD_RETRY_ATTEMPTS` | `3` | Attempts per OpenBao call to a group member; only retryable errors are retried |
| `ORBITPORT_THRESHOLD_RETRY_BACKOFF_MILLIS` | `100` | Base backoff between attempts in milliseconds, multiplied by the attempt number |

The plugin holds no group configuration: each request carries the members' OpenBao URLs and mounts, resolved by the gateway from `ORBITPORT_THRESHOLD_GROUPS`.

### Plugin: `account`

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_ACCOUNT_DASHBOARD_URL` | required | HTTPS base URL of the dashboard backend. Plugin calls `/service/credits/hold`, `/service/credits/hold/:id/settle`, and `/service/credits/hold/:id/release`. |
| `ORBITPORT_ACCOUNT_AUTH0_DOMAIN` | required | Auth0 tenant domain used for the M2M client credentials grant. |
| `ORBITPORT_ACCOUNT_AUTH0_AUDIENCE` | required | Audience requested when minting the M2M token. Same audience the dashboard's `ServiceAuthGuard` accepts. |
| `ORBITPORT_ACCOUNT_AUTH0_CLIENT_ID` | required | M2M application client_id. Must be present in the dashboard's `ALLOWED_SERVICE_CLIENT_IDS`. |
| `ORBITPORT_ACCOUNT_AUTH0_CLIENT_SECRET` | required | M2M application client_secret. |
| `ORBITPORT_ACCOUNT_CREDITS_PER_UNIT` | `1` | Credits charged per compute unit. Gateway always sends `units=1` in MVP; future operations may vary. |
| `ORBITPORT_ACCOUNT_HTTP_TIMEOUT_SECS` | `5` | HTTP timeout per dashboard request. The gateway bounds settle and release at a hard 2 s regardless. |
| `ORBITPORT_ACCOUNT_ALLOW_INSECURE` | unset | When `true`, accepts a non-`https://` `ORBITPORT_ACCOUNT_DASHBOARD_URL`. Local dev only: the M2M bearer leaks in plaintext. Plugin refuses to start otherwise. |

The plugin is fail-closed: missing required env refuses startup; non-https dashboard URL refuses startup unless `ORBITPORT_ACCOUNT_ALLOW_INSECURE=true`; dashboard 5xx → gateway 503; insufficient credits → gateway 402.

Credit lifecycle: the gateway `Hold`s (deduct + gate) before serving, then reports the terminal outcome: `Settle` on success (commits the hold), `Release` on failure (refunds). Both settle and release are best-effort with a hard 2 s timeout; a dropped call leaves the hold unresolved, and the dashboard sweeper refunds unresolved orphans after its TTL. This errs toward revenue loss, never overcharge.

JSON-RPC requests are parsed and validated before the hold, so a malformed or invalid request never takes one. The hold's `operation` is the dashboard's ledger label and price key: the RPC method, with `kms.CreateKey:<KeySpec>` and `kms.Sign:<SigningAlgorithm>` adding their validated variant. Full table in the [account plugin README](plugins/pkg/plugin/account/README.md#operation-tags).

### Plugin: `accountnoop`

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_ACCOUNTNOOP_KMS_TENANT` | `noop-tenant` | KMS tenant returned in every `Hold` response |

Development only: every hold is granted, nothing is charged and no PAT can be revoked.

### Compose stacks

Read by compose interpolation, not by the binaries:

| Env var | Default | Purpose |
| --- | --- | --- |
| `ORBITPORT_OPENBAO_ETH_PLUGIN_DIR` | `../openbao-eth-plugin` | Checkout of the OpenBao Ethereum plugin, built into the OpenBao container |
| `ORBITPORT_OPENBAO_PQC_PLUGIN_DIR` | `../openbao-pqc-plugin` | Checkout of the OpenBao PQC plugin |
| `ORBITPORT_OPENBAO_PQC_BACKEND` | `openssl` | PQC backend the OpenBao PQC plugin is built with |
| `ORBITPORT_OPENBAO_THRESHOLD_PLUGIN_DIR` | `../openbao-threshold-plugin` | Checkout of the OpenBao threshold plugin (`dev.docker-compose.yaml` only) |

## Protobuf workflow

Proto sources live at top-level [`proto/`](proto/). After editing:

1. `make protoc` regenerates Go bindings into `plugins/proto/plugins/`. It runs `plugins/scripts/protoc.sh` with `protoc-gen-go` and `protoc-gen-go-grpc`, needs `protoc` on `PATH`, and covers `proto/plugins/` only.
2. Rust bindings are produced at build time, so no manual step, but `protoc` must be installed. `gateway/build.rs` uses `tonic-prost-build` for everything under `proto/plugins/` and `proto/services/` except `proto/services/kms.proto`, which `crates/kms-api/build.rs` compiles with `prost-build` into the public KMS types.
3. CI runs `make protoc-dry-run` in `plugins/` to ensure the checked-in Go code is in sync.

## Testing

| Suite | Command | Notes |
| --- | --- | --- |
| Rust + Go unit tests | `make test` | `go test` over every package in `plugins/`, gateway tests minus `test_e2e*`, then the `kms-api`, `mcp-core` and `mcp` crates |
| Shared KMS types and local MCP | `make mcp-test` | The three non-gateway crates only |
| Go race detector | `make race` in `plugins/` | |
| Lint (clippy + golangci-lint) | `make lint` | |
| Format | `make fmt` | Rewrites files (`go fmt`, `cargo fmt --all`); CI checks with `cargo fmt --all -- --check` |
| Gateway e2e with setup | `make e2e` | `cargo test --test e2e_* --features localtest,kms_threshold` |
| Gateway e2e against a running stack | `make e2e-lazy` | Same suites without `localtest`; start the stack with `make devenv` or `make devenv-up` first |

With the `localtest` feature, each e2e suite calls `pre_test` in `gateway/tests/common.rs`: if `docker ps` shows no container named `gateway`, it runs `docker-compose -f dev.docker-compose.yaml --env-file .dev.env up -d --build --force-recreate` from the repo root (`OPTEST_DOTENV` overrides the env file). `post_test` runs `docker-compose -f dev.docker-compose.yaml down` only when that test started the stack. `gateway/tests/e2e_pat.rs` never calls either, so it needs the stack already running under both targets. `gateway/tests/e2e_threshold_dkg.rs` is compiled only with the `kms_threshold` feature.

The e2e suites read `OPTEST_URL` (default `http://localhost:8080`) and `OPTEST_TOKEN`; `e2e_pat` also reads `OPTEST_INTERNAL_URL`, `OPTEST_JWKS_URL` and `OPTEST_SERVICE_TOKEN`. The live Transit signing test in `plugins/pkg/plugin/patissuer/transit_test.go` is skipped unless `ORBITPORT_PATISSUER_LIVE_TEST=1` and the dev stack is up.

## Docker

- `op-gateway:<tag>`: Rust gateway, built from `gateway/Dockerfile` with the repo root as context.
- `op-plugin:<tag>`: multi-purpose Go plugin binary (dispatched by `ORBITPORT_PLUGIN`), built from `plugins/Dockerfile`.

Runtime base images come from `dhi.io` and are distroless: no shell and no package manager. Building needs `docker login dhi.io`; container healthchecks run the binary's own `healthcheck` argument. All images run as an unprivileged user (`65532`). Build locally with `make docker-build`. Images are published to `ghcr.io/spacecomputer-io/orbitport/` on semver tags via `.github/workflows/build_push.yml`. `gateway/hardened.Dockerfile` and `plugins/hardened.Dockerfile` are the digest-pinned variants built by `.github/workflows/build_push_dhi.yml`.

## CI/CD

Workflows live in `.github/workflows/`:

- `plugins.yml`: Go build, test, race, lint, protoc check.
- `gateway.yml`: Rust fmt, clippy, workspace build, gateway and MCP crate tests.
- `e2e.yml`: builds the images, starts the dev stack with `.dev.env.ci`, runs `make e2e-lazy`.
- `build_push.yml`: Docker build & push on version tags.
- `build_push_dhi.yml`: manually dispatched build, scan, sign and push of the hardened images.
- `mcp-release.yml`: builds and releases the `kms-mcp` executable on `mcp-v*` tags.
- `go-vuln-scan.yml` / `rust-vuln-scan.yml`: vulnerability scanning.
- `branch_name.yml`: branch naming convention check.
