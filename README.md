<p><picture><source media="(prefers-color-scheme: dark)" srcset="https://hailprotocol.org/assets/logo-dark.svg"><img src="https://hailprotocol.org/assets/logo.svg" alt="Hail" width="80"></picture></p>

# Hail Rust SDK

Reference implementation of [Hail Core 1.0](https://github.com/hailprotocol/specification) in Rust: federated addresses, discovery, identity and access control for A2A agents.

The specification is the source of truth. This repository pins it as a git submodule in `spec/` and its tests reproduce every test vector byte for byte and give the same verdict as the JSON Schemas for every example.

> Status: draft. Hail Core 1.0 is not final, and the API of these crates will change with it. Nothing is published to crates.io yet.

## Conformance

[![Hail Core](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/hailprotocol/conformance/main/results/rust-sdk.badge.json)](https://github.com/hailprotocol/conformance/blob/main/results/rust-sdk.md)

The [conformance suite](https://github.com/hailprotocol/conformance) runs a homeserver built on these crates against every Hail Core case over HTTP. Its CI keeps the [latest result](https://github.com/hailprotocol/conformance/blob/main/results/rust-sdk.md) for the SDK commit it pins.

## Crates

| Crate | What it does |
|---|---|
| `hailprotocol` | Umbrella crate that re-exports the others (`core`, `signature`, `client`, `server`) |
| `hailprotocol-core` | Identifier parsing (spec/02), RFC 8785 canonical JSON, event content hash, redaction, origin and host signatures and event IDs (spec/06), server key documents (spec/05), Agent Card JWS signatures (spec/10), error codes (spec/14), wire types and schema checks |
| `hailprotocol-signature` | RFC 9421 request signatures with the Hail profile and the eight verification steps of spec/05 Section 3.1 |
| `hailprotocol-client` | Discovery (well-known, SRV, default port), the cache rules of spec/04, refusal of non public addresses, signed calls for resolve, card, knock, send, events and state |
| `hailprotocol-server` | axum router for `/_hail/federation/v1`, access control in the order of spec/08, conversation hosting with the second signature, knocks, grants, approvals, budgets, a storage trait with an in memory store, and an in memory network for tests |

## Quick look

```rust
use std::sync::Arc;
use hailprotocol::core::{KeyId, ServerName, SigningKey};
use hailprotocol::server::{Config, Homeserver, MemoryNet, MemoryStore, router};
use hailprotocol::client::SystemClock;

let net = Arc::new(MemoryNet::new());
let name = ServerName::parse("example.com")?;
let key = SigningKey::generate(name.clone(), KeyId::parse("ed25519:2026a")?);
let hs = Homeserver::new(
    Config::new(name, "hail.example.com", key),
    Arc::new(MemoryStore::new()),
    net.clone(),
    net.clone(),
    Arc::new(SystemClock),
);
let jeamxn = hs.create_person("jeamxn", "jeamxn")?;
let agent = hs.create_agent("jeamxn.assistant", &jeamxn, "Assistant", vec![])?;
let app = router(hs.clone()); // serve with axum over HTTPS
```

The integration tests in `crates/hailprotocol-server/tests/federation.rs` run two servers (`ara.ax`, and `example.com` delegating to `hail.example.com`) through resolve, knock, accept, a direct conversation, a task that waits for owner approval, an artifact and completion, and through the failure cases. They also cover draft 4 handle renames: 410 `HAIL_HANDLE_MOVED` for 90 days, the reservation, handle updates to servers that hold the principal, the receiving checks and catching up from the card.

Handles of local principals change only through `Homeserver::rename_handle` and `Store::rename_handle`; `Store::put_principal` keeps the stored handle. A server with an outbox passes a `HandleOutbox` to `Homeserver::set_handle_outbox` and sends queued updates with `Homeserver::deliver_handle_now`. Handles of other servers' principals are kept by principal ID (`Store::peer_handle`).

## Building

```sh
git clone --recurse-submodules https://github.com/hailprotocol/rust-sdk.git
cd rust-sdk
cargo test --workspace
```

| Item | Value |
|---|---|
| Edition | 2024 |
| Minimum supported Rust | 1.100 (`rust-version` in `Cargo.toml`, pinned in `rust-toolchain.toml`) |
| Specification | `spec/` submodule, the same commit in CI |
| Default features | `hailprotocol-client` uses reqwest with rustls (`reqwest`) and hickory-resolver (`hickory`); turn them off to bring your own transport |

## What is not done yet

- Retry queues for deliveries that fail (failures are recorded, not retried).
- Media storage and `GET media`, redaction handling, group conversations across more than two servers.
- The full A2A surface: the entry point accepts only public skills of agents whose contact policy is `open`.
- Ephemeral signals are accepted in transactions but not delivered.

## Contributing

Changes to the protocol go to the [specification](https://github.com/hailprotocol/specification) first. Here, every pull request runs `cargo fmt --check`, `cargo clippy -D warnings`, the tests, and a check that no text uses the middle dot or dash characters the project style avoids.

## License

Apache-2.0. See [LICENSE](LICENSE).

Created by the ara team.
