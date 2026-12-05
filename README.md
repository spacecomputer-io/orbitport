# SpaceComputer | Orbitport

![spacecomputer logo](https://raw.githubusercontent.com/spacecomputer-io/media-kit/refs/heads/main/SpaceComputer/logo/SpaceComputer_banner.png)

![Plugins](https://github.com/spacecomputer-io/orbitport/actions/workflows/plugins.yml/badge.svg?branch=main)
![Gateway](https://github.com/spacecomputer-io/orbitport/actions/workflows/gateway.yml/badge.svg?branch=main)
![E2E](https://github.com/spacecomputer-io/orbitport/actions/workflows/e2e.yml/badge.svg?branch=main)
![Build & Push Image](https://github.com/spacecomputer-io/orbitport/actions/workflows/build_push.yml/badge.svg)

## What is Orbitport?

Orbitport is a unified gateway to space-based orbital services operated by SpaceComputer. It gives web2 and web3 applications a single, secure entry point to services served from multiple providers and satellites. Today that means `KMS`. This repository ships a local Docker setup (see [Running locally](#running-locally)).

## Services

- **KMS**: multi-tenant Key Management Service backed by OpenBao. Encrypt/decrypt with Transit (`AES_256_GCM96`), generate data keys and rotate keys (Transit only), sign with Transit (ECDSA P-256/P-384, Ed25519, RSA-4096), Ethereum (secp256k1, including EIP-191) and PQC ML-DSA (44/65/87), and store/retrieve JSON secrets through the KMS key-store. ML-KEM is disabled: `kms.Encapsulate`, `kms.Decapsulate` and ML-KEM key creation return an error. See the [`kms`](plugins/pkg/plugin/kms/README.md) plugin. Try it with the runnable use cases in [`examples/kms`](examples/kms/).
- **Threshold KMS**: `kms_threshold.CoordinateDKG` runs distributed key generation across the OpenBao nodes of a configured group, served by the `threshold` plugin.
- **spaceTEE**: Space Trusted Execution Environment. Planned.

## Architecture

```
                  ┌──────────┐
    HTTP/JSON ──▶ │ gateway  │ ──▶ plugin-auth       (PAT and service-token validation)
    JSON-RPC      │  (Rust)  │ ──▶ plugin-account    (credit holds, KMS tenant) ──▶ dashboard backend
                  │          │ ──▶ plugin-kms        ──▶ OpenBao
                  │          │ ──▶ plugin-threshold  ──▶ OpenBao nodes
                  └──────────┘ ──▶ plugin-patissuer  (mints PATs, internal port only)
                                        ▲
                  ┌──────────────┐      │
    HTTP (JWKS) ─▶│ plugin-jwks  │ ─────┘
                  └──────────────┘
```

The dev stack runs `authnoop` and `accountnoop` in place of `auth` and `account`. For a deeper walk-through (gRPC wiring, plugin internals, env-var reference, protobuf workflow), see [`CONTEXT.md`](CONTEXT.md). A flat repo map is in [`llms.txt`](llms.txt).

## Running locally

The fast path uses the dev compose stack (`dev.docker-compose.yaml`), which runs the `authnoop` and `accountnoop` plugins and a local OpenBao, so no external credentials are required. It builds three OpenBao plugins from sibling checkouts (`../openbao-eth-plugin`, `../openbao-pqc-plugin`, `../openbao-threshold-plugin`). A missing checkout is skipped without error, and its scheme (Ethereum, PQC or threshold DKG) then fails at request time; Transit works without any of them. The gateway and plugin images are based on `dhi.io`, so run `docker login dhi.io` first. See the [dev guide](docs/DEV_GUIDE.md).

```bash
git clone https://github.com/spacecomputer-io/orbitport.git
cd orbitport
make devenv-up          # builds images, starts dev compose stack
curl http://localhost:8080/healthz   # retry until it returns 200; the gateway waits for its plugins
```

Smoke-test a KMS request once the stack is up. `authnoop` accepts any bearer token:

```bash
curl -X POST http://localhost:8080/api/v1/rpc \
  -H "Authorization: Bearer test_access_token" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"kms.GetCapabilities","params":{}}'
```

Teardown:

```bash
make devenv-down
```

## API

The full HTTP and JSON-RPC reference lives in [`swagger.yaml`](swagger.yaml).

Customer requests require a PAT. Auth0 service tokens are accepted only on
internal service routes such as PAT issuance, not the customer API.

Example request, with your PAT in `$TOKEN` (on the dev stack any non-empty token works). `Description` and `Tags` are required fields, and the `ETHEREUM` scheme needs the Ethereum OpenBao plugin:

```bash
curl -X POST http://localhost:8080/api/v1/rpc \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"kms.CreateKey","params":{"Description":"","Scheme":"ETHEREUM","KeySpec":"ECC_SECG_P256K1","KeyUsage":"SIGN_VERIFY","Alias":"my-key","Tags":[]}}'
```

## Local MCP Server

Agents can use KMS through the local `kms-mcp` stdio executable, which calls the existing
gateway JSON-RPC API with your PAT. It adds no public MCP endpoint; manual API
calls remain available with the same PAT authentication. Build with `make mcp-build`. Installation,
harness configuration, opt-in tools and release verification are documented in
[`mcp/README.md`](mcp/README.md). See [client setup](mcp/CLIENT_SETUP.md) for
file-based PAT configuration for Claude Desktop, Codex desktop, Claude Code
and Codex CLI, plus manual terminal testing.

## Configuration

Gateway and plugin settings are prefixed `ORBITPORT_` (logging uses `RUST_LOG*` and `GOLOG_LOG_LEVEL`). The settings for the production-shaped `docker-compose.yaml` stack are listed in the source-controlled [`.example.env`](.example.env); per-knob descriptions live in [`CONTEXT.md`](CONTEXT.md#configuration). For local dev the defaults in `dev.docker-compose.yaml` are sufficient.

## Testing

```bash
make test        # unit tests (Go plugins, gateway, KMS API and MCP crates)
make lint        # golangci-lint + clippy
make e2e-lazy    # e2e suites against an already running dev stack
make e2e         # same suites with the `localtest` feature
```

With `localtest`, each test outside `e2e_pat` starts the dev compose stack when no `gateway` container is running and stops it afterwards. `e2e_pat` always needs the stack already up, so run `make devenv-up` before either target. See [`CONTEXT.md`](CONTEXT.md#testing) for more.

## Links

* [SpaceComputer docs](https://docs.spacecomputer.io)
* [Orbitport user guide](https://docs.spacecomputer.io/using-orbitport/user-guide)
* [Orbitport dev/internal docs](docs/README.md)

## Contributing

We welcome contributions to Orbitport! Please see our [contributing guidelines](CONTRIBUTING.md) for more information on how to get involved.

## License

Orbitport is licensed under the Apache License 2.0. See the [LICENSE](LICENSE) file for more information.
