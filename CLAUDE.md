# Project Instructions

## Project Overview

`spf-check` is a Rust web service that verifies whether a `target` domain is authorized to send mail on behalf of another `domain` according to that domain's SPF (Sender Policy Framework) record.

The service exposes:

- `GET /api/v1/check-spf?domain={domain}&target={target}` — the core check
- `GET /health` — liveness probe
- `GET /ui` — minimal HTML UI (single embedded page)

Built on `axum` (HTTP), `tokio` (async runtime), `trust-dns-resolver` (DNS), `decon-spf` (SPF parsing), and `serde`.

## Repository Layout

This is a **Cargo workspace** with three crates:

- The **binary** `spf-check` at the workspace root (axum HTTP service).
- The **library** `spf_checker` under `crates/spf_checker/` (core SPF resolution logic, reusable as a standalone library).
- The **test helper** `fake_dns` under `crates/fake_dns/` (unpublished, used only as a dev-dependency; see "Testing & Benchmarking").

```
spf-check/
├── Cargo.toml                          # workspace + binary `spf-check`, edition 2021
├── src/
│   ├── main.rs                         # axum server, routing, HTTP handlers, response types
│   └── html/ui.html                    # UI, embedded at compile time via include_str!
├── crates/
│   ├── spf_checker/
│   │   ├── Cargo.toml                  # library `spf_checker`
│   │   ├── src/lib.rs                  # SpfChecker + SpnResolver trait + tests
│   │   └── tests/tokio_resolver.rs     # TokioAsyncResolver against the fake DNS server
│   └── fake_dns/
│       ├── Cargo.toml                  # test helper `fake_dns` (publish = false)
│       └── src/lib.rs                  # minimal DNS server on localhost for tests
├── test-service.js                     # external Node.js smoke-test script
├── Dockerfile, docker-compose.yml
└── .github/workflows/                  # test.yml, clippy.yml, publish.yml, update-dockerhub-readme.yml
```

There is currently **no top-level `tests/` directory and no `benches/` directory**. Create them when first needed (see "Testing & Benchmarking").

### Module Map

- **`src/main.rs`** (binary `spf-check`) — server bootstrap (binds `0.0.0.0` on the port from `PORT`, default `8080`), axum router, request/response structs (`SpfCheckParams`, `SpfCheckResponse`, `ErrorResponse`), `log_message` helper, and the `TokioAsyncResolver` factory. Depends on `spf_checker` via path dependency.
- **`crates/spf_checker/src/lib.rs`** (library `spf_checker`) — `SpfChecker` struct holding an `Arc<dyn SpnResolver + Send + Sync>`. The `SpnResolver` trait abstracts DNS so tests can substitute a `MockResolver` instead of hitting real DNS. `TokioAsyncResolver` implements `SpnResolver` for production. `DNS_LOOKUP_LIMIT = 10` enforces the SPF lookup limit and `DEFAULT_TIME_BUDGET` the time budget per check. SPF-specific dependencies (`decon-spf`, `ipnetwork`, `async-trait`, `thiserror`, `tokio` for timeouts, `trust-dns-resolver`) live here.
- **`src/html/ui.html`** — a self-contained HTML page; no separate frontend build step.

## Check Behavior

`SpfChecker::check` evaluates the SPF record of `domain` the way receivers do (RFC 7208), for every sending network of the `target`, and reports the receiver's result (`SpfResult`).

1. **Resolve the target** (`resolve_target_networks`). The target is expected to be the SPF record of a sending service that lists the networks it sends from, so its chain is flattened without regard to order: every pass-qualified `ip4`/`ip6` network, following pass-qualified includes and the redirect. These networks are the *probes*. A target without networks gets the single probe `ByName`, which only an `include:` of the target (or `all`) matches.
2. **Evaluate the domain** (`evaluate_record`), terms left to right. The first term that matches a probe decides its result by the term's qualifier (`+` pass, `-` fail, `~` softfail, `?` neutral). Evaluation of the domain's record stops at the first probe decided other than `pass`, or when every probe is decided.
   - `ip4`/`ip6` matches the probes it contains. A wider network covers a narrower one, not the other way around; IPv4 never covers IPv6; a partial overlap does not match.
   - `include:` of the target by name matches every probe without a lookup. Any other `include:` is evaluated recursively; it matches the probes for which it results in `pass` (RFC 7208, section 5.2).
   - `all` matches every remaining probe.
   - `a`, `mx`, `ptr` and `exists` are **intentionally not resolved**: they never match, but count towards the lookup limit.
   - Probes no term matched get the result of `redirect=`, or `neutral`. A `redirect` is ignored if the record contains `all` (section 6.1).
3. **Errors end the evaluation where they occur**, as for receivers. Terms after the deciding one are never evaluated, so errors there do not matter.
   - `temperror`: a lookup failed (timeout, SERVFAIL, REFUSED, ...) or was still pending when the time budget ran out (`DEFAULT_TIME_BUDGET`, 2 s, shared by target and domain; set with `SpfChecker::with_time_budget`; HTTP clients must wait longer). Lookups that answer immediately, such as cached ones, still succeed after the budget has run out.
   - `permerror`: a syntax error anywhere in a record (the whole record is invalid, section 4.6), more than one SPF record (section 4.5), an `include:`/`redirect=` domain without SPF record, more than 10 lookups for `include`, `a`, `mx`, `ptr`, `exists` and `redirect` (section 4.6.4; the lookup of the domain itself does not count), or an `include:`/`redirect=` domain with a macro (`UNSUPPORTED_MACRO`). Macros are not expanded, since receivers expand them with the sender's IP and address; looking such a name up literally would give an answer that depends on the resolver (SERVFAIL or NXDOMAIN). This is `permerror`, not `temperror`, because only a change to the record resolves it.
   - NXDOMAIN, or NOERROR without TXT records, means no SPF record. For the domain itself the result is `none`, which is not an error.
   - A failure while resolving the **target** makes the result `temperror`, unless the domain passes by including the target by name, has no record, or ends in an error of its own (`conclude`).
   - `CheckResult::error` holds the error. `temperror` is the only result another attempt may change, so clients shorten their cache lifetime on it.
4. Records are looked up once per check (`Evaluation::records`); `visited` counts the actual lookups.

Records are parsed term by term (`parse_spf_record`) instead of with `Spf::from_str`, so there is no length limit. Term names are lowercased first (`lowercase_term_names`), since they are case-insensitive (section 4.6.1) but `decon-spf` only recognizes lowercase ones; values stay untouched, because macro letters are case-sensitive. Every modifier but `redirect` (`exp`, RFC 6652 `ra`/`rp`/`rr`, unknown ones) is ignored, as section 6 requires for unknown modifiers; the values of unevaluated mechanisms are not validated.

`included_domains` lists the evaluated `include:` domains in evaluation order.

Domain names are normalized (`normalize_domain`: trimmed, trailing dot removed, lowercased) both for the `domain`/`target` input and for `include:`/`redirect=` values read from records, since DNS names are case-insensitive.

## Development Workflow

- **Run the service**: `cargo run` — listens on `0.0.0.0:8080` by default; override the port with `PORT=<port>`.
- **UI**: open `http://localhost:8080/ui` in the browser.
- **Health probe**: `GET http://localhost:8080/health` returns 200.
- **External smoke test**: `node test-service.js` (Node.js, hits the running service).
- **Release build**: `cargo build --release` then `./target/release/spf-check`.
- **Lint**: `cargo clippy --workspace --all-targets -- -D warnings`.
- **Tests**: `cargo test --workspace` (or just `cargo test` — the workspace's `default-members` already covers both crates).

## API Contract

`GET /api/v1/check-spf?domain={domain}&target={target}` — both query parameters are required. Both are normalized with `normalize_domain` before the check, and the response echoes the normalized values.

**Success (`200 OK`)** — every completed check, including `permerror` and `temperror`. JSON body matching `SpfCheckResponse` in `main.rs`:

```json
{
  "result": "pass",
  "checked_domains": 3,
  "domain": "example.com",
  "target": "spf.easybill-mail.de",
  "elapsed_ms": 42,
  "spf_record": "v=spf1 include:spf.easybill-mail.de ~all",
  "included_domains": ["spf.easybill-mail.de"],
  "error": null
}
```

`result` is one of `pass`, `fail`, `softfail`, `neutral`, `none`, `permerror`, `temperror`. `error` is `null` or `{ "domain": "...", "reason": "DNS_LOOKUP_FAILED" | "TIME_BUDGET_EXCEEDED" | "MULTIPLE_SPF_RECORDS" | "MISSING_SPF_RECORD" | "SPF_PARSE_FAILED" | "DNS_LOOKUP_LIMIT_EXCEEDED" | "UNSUPPORTED_MACRO", "detail": "<resolver or parser message>" }`.

**Invalid input (`400 BAD_REQUEST`)** — a missing parameter (rejected by axum), or a `domain`/`target` that is empty after normalization. The latter returns `{ "error": "INVALID_DOMAIN" }`.

## Language & Documentation

- All content in the codebase must be in English. This includes source code, identifiers, comments, commit messages, `CLAUDE.md`, skill files, and any other repository artifacts.
- Write comments only at code locations that are particularly complex or non-obvious. Do not narrate what the code does — well-named identifiers handle that.
- Add doc blocks (`///`) to every **public API** to explain its purpose, parameters, return values, and any invariants the caller must respect.

## Code Quality & Linting

- Run `cargo clippy` after **every** change to lint the project.
- Use `cargo clippy --fix` to auto-resolve fixable issues.
- Any clippy warnings or errors that remain after `--fix` must be addressed manually before the task is considered complete.
- **CI enforcement**: `.github/workflows/linting.yml` runs `cargo clippy --workspace --all-targets --locked -- -D warnings` and `.github/workflows/tests.yml` runs `cargo test --workspace --all-targets --locked` on every PR against `main`. Keep them green locally before pushing — CI is the authoritative gate.

## Testing & Benchmarking

- **Unit tests** belong next to the module under `#[cfg(test)] mod tests` and must use the `SpnResolver` trait with a mock (see `MockResolver` in `crates/spf_checker/src/lib.rs`). Never hit real DNS in unit tests.
- Code that needs a real `TokioAsyncResolver` uses the `fake_dns` crate instead of real DNS: `fake_dns::resolver(zone)` starts a minimal DNS server on localhost that answers TXT queries from a fixed zone (NXDOMAIN otherwise) and returns a resolver that only queries it. `fake_dns::resolver_failing(zone, servfail_domains)` additionally answers SERVFAIL for the given domains. This covers the `TokioAsyncResolver` implementation of `SpnResolver` (`crates/spf_checker/tests/tokio_resolver.rs`) and the HTTP handler tests in `main.rs`, which build the router with `app(SpfChecker::new(resolver))`.
- **Integration tests** belong in a dedicated top-level `tests/` directory (create it on first need). The HTTP tests stay in `main.rs` for now, because a binary crate's private items (such as `app`) are not reachable from `tests/`.
- **Benchmarks**: there is no `benches/` directory yet. Add one (with `criterion` or similar) before relying on `cargo bench`.
- Performance budgets are not formally defined. Until they are, treat regressions in `elapsed_ms` from the existing handler tests as the informal signal.

## Architecture & Design

- Follow these standards rigorously: **DRY**, **SOLID**, and **No Leaky Abstraction**.
- The `SpnResolver` trait is the canonical seam between the SPF logic and DNS. Add new SPF-resolution code on top of this abstraction, not directly against `TokioAsyncResolver`, so tests stay deterministic.

## Data Types & Allocation

- Think carefully about which data type fits the access pattern. For example, if the workload performs many front/back inserts and deletes, prefer `VecDeque` over `Vec`.
- Avoid heap allocation when stack allocation is feasible. Prefer fixed-size arrays whenever the size is known at compile time.

## Rust Style

- Edition: **2021**. Avoid 2024-edition-only constructs.
- Prefer "easymode" Rust: instead of fighting the borrow checker for marginal performance gains, use `Copy` and `Clone`. Try `Copy` first; only fall back to implementing `Clone` when the value is too complex to copy cheaply.
- Prefer `impl Fn` / `impl FnOnce` / `impl FnMut` (`impl Trait` in argument position) over generic type parameters when accepting closures, to keep signatures clean.
- Async traits use the `async-trait` crate (see `SpnResolver`). Stay with `async-trait` for object-safe traits like this one; native AFIT is not yet sufficient for the trait-object usage in `SpfChecker`.

## Error Handling

- For application/binary code that uses `Result`, use [`anyhow`](https://docs.rs/anyhow) (`use anyhow::Result;`). The binary `spf-check` uses `anyhow`.
- The `spf_checker` library exposes typed errors via [`thiserror`](https://docs.rs/thiserror): `LookupError` from `SpnResolver::find_spf_record`, and `EvaluationError` with `ErrorKind` in `CheckResult::error`. `SpfChecker::check` itself cannot fail: errors are part of the SPF result. Keep it that way, so consumers can match on specific variants.

## Dependencies & Build

- `decon-spf` comes from crates.io. Only its term parsers (`ParsedMechanism`, `Mechanism`) are used, never `Spf::from_str`, whose 512-character record limit is too low for real records (a fork raising it to 1024 was used before). Keep it that way, or the length limit returns. The dependency lives in `crates/spf_checker/Cargo.toml`, not the binary.
- `decon-spf` still depends on `ipnetwork` 0.20, so `Cargo.lock` contains both 0.20 and the newer version `spf_checker` uses directly. This is harmless: `ip4`/`ip6` values are taken from `decon-spf` as strings and parsed with our own `ipnetwork` version. Drop the duplicate once `decon-spf` is updated.
- Release profile already enables LTO:
  ```toml
  [profile.release]
  lto = true
  codegen-units = 1
  ```
  Keep both settings — they are required to maximize runtime performance.
- No MSRV is promised. The latest stable toolchain is the supported target.
