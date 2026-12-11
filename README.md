# SPF Check

<!--DESC:Service checks if a domain is within another's SPF record chain.:DESC-->
A high-performance web service that checks if a target domain is included (directly or indirectly) in another domain's SPF (Sender Policy Framework) record chain.


## Features

- 🚀 Fast asynchronous DNS lookups
- 🔄 Recursive checking of SPF include chains
- 📋 Returns complete SPF record and include chain information
- 💓 Health check endpoint
- 🔒 Secure and efficient with Rust
- 🌐 Easy to use HTML UI

## API

### Check SPF Record

Checks if a target domain is included in another domain's SPF record chain.

```http
GET /api/v1/check-spf?domain={domain}&target={target}
```

#### Parameters

- `domain`: The domain to check the SPF record for (e.g., `example.com`)
- `target`: The SPF domain of the sending service whose authorization is checked (e.g., `_spf.example.com`). Its pass-qualified `ip4`/`ip6` networks, including those of its includes and redirect, are collected regardless of order; terms with other qualifiers are ignored

#### Success Response

```json
{
    "result": "pass",
    "checked_domains": 3,
    "domain": "example.com",
    "target": "spf.protection.outlook.com",
    "elapsed_ms": 42,
    "spf_record": "v=spf1 include:spf.protection.outlook.com -all",
    "included_domains": ["spf.protection.outlook.com"],
    "error": null
}
```

The SPF record of `domain` is evaluated the way receivers do (RFC 7208), for every `ip4`/`ip6` network the `target` publishes: terms left to right, includes as they come, the first matching term decides. Terms after it are not evaluated, so a broken include after the target's does not matter, while one before it does.

- `result`: `pass`, `fail`, `softfail`, `neutral`, `none` (no SPF record), `permerror` (invalid record, more than one record, include without record, more than 10 DNS lookups, macro in an include or redirect) or `temperror` (a lookup failed or exceeded the time budget of 2 seconds, so another attempt may give a different result; a failed lookup for the target also counts, unless the domain includes the target by name). With several networks, the first result other than `pass`
- `checked_domains`: Number of SPF records looked up, for the domain and the target together
- `domain`: The domain that was checked, normalized (lowercase, without surrounding whitespace or trailing dot)
- `target`: The domain that was searched for, normalized the same way
- `elapsed_ms`: Time taken for the check in milliseconds
- `spf_record`: The complete SPF record of the checked domain, or `null` if it has none (`result: none`), its lookup failed (`temperror`) or it publishes more than one (`permerror`)
- `included_domains`: The `include:` domains evaluated, in evaluation order
- `error`: The error behind a `permerror` or `temperror` (otherwise `null`), with `domain`, `reason` (`DNS_LOOKUP_FAILED`, `TIME_BUDGET_EXCEEDED`, `MULTIPLE_SPF_RECORDS`, `MISSING_SPF_RECORD`, `SPF_PARSE_FAILED`, `DNS_LOOKUP_LIMIT_EXCEEDED` or `UNSUPPORTED_MACRO`) and a human-readable `detail`

`a`, `mx`, `ptr` and `exists` mechanisms are not resolved: they never match, but count towards the limit of 10 DNS lookups. Macros (`%{i}`, `%{d}`, ...) are not expanded: an `include:` or `redirect=` with a macro is reported as `permerror` with `UNSUPPORTED_MACRO` when the evaluation reaches it, since receivers expand it with the sender's IP and address, which the check does not know.

#### Error Response

```json
{
    "error": "INVALID_DOMAIN"
}
```

- `INVALID_DOMAIN` (`400 Bad Request`): `domain` or `target` is empty

### Health Check

```http
GET /health
```

Returns `200 OK` if the service is running.

### HTML UI

```url
http://localhost:8080/ui
```
Returns a simple HTML UI for checking SPF records.

## Example Usage

Check if outlook.com's SPF is included in example.com's SPF chain:

```bash
curl "http://localhost:8080/api/v1/check-spf?domain=example.com&target=spf.protection.outlook.com"
```

And an example that should actually come back positive, check if the SPF chain of `easybill.de` includes `_spf.easybill.de`:
```bash
curl "http://localhost:8080/api/v1/check-spf?domain=easybill.de&target=_spf.easybill.de"
```


## Installation

1. Ensure you have Rust installed
2. Clone the repository
3. Build and run:

```bash
cargo build --release
./target/release/spf-check
```

The service will listen on `0.0.0.0:8080` by default.

## Configuration

| Environment variable | Default | Description                                                  |
|----------------------|---------|--------------------------------------------------------------|
| `PORT`               | `8080`  | Port to listen on. The service always binds to `0.0.0.0`.    |

```bash
PORT=3000 ./target/release/spf-check
```

### Testing
Es bietet sich an, direkt coverage zu erstellen. Dafür `cargo install cargo-llvm-cov`, und dann `cargo llvm-cov --workspace --open --output-dir=coverage`.

## Performance

- Asynchronous processing allows handling multiple requests simultaneously
- Each request maintains its own state, preventing cross-request interference
- Efficient DNS caching through the trust-dns-resolver

## Dependencies

- axum: Web framework
- tokio: Async runtime
- trust-dns-resolver: DNS resolution
- decon-spf: SPF record parsing
- serde: Serialization/Deserialization
- chrono: Timestamp formatting
