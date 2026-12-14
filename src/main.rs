use anyhow::Context;
use axum::response::Html;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
    routing::get,
    Router,
};
use serde::{Deserialize, Serialize};
use spf_checker::{normalize_domain, CheckResult, EvaluationError, SpfChecker};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::TcpListener;
use trust_dns_resolver::config::{ResolverConfig, ResolverOpts};
use trust_dns_resolver::TokioAsyncResolver;

static CARGO_PKG_NAME: &str = env!("CARGO_PKG_NAME");
static CARGO_PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

const PORT_ENV: &str = "PORT";
const DEFAULT_PORT: u16 = 8080;

type Result<T> = anyhow::Result<T>;

#[derive(Debug, Deserialize)]
struct SpfCheckParams {
    domain: String,
    target: String,
}

#[derive(Debug, Serialize)]
struct SpfCheckResponse {
    result: &'static str,
    checked_domains: usize,
    domain: String,
    target: String,
    elapsed_ms: u64,
    spf_record: Option<String>,
    included_domains: Vec<String>,
    error: Option<EvaluationErrorResponse>,
}

#[derive(Debug, Serialize)]
struct EvaluationErrorResponse {
    domain: String,
    reason: &'static str,
    detail: String,
}

impl From<EvaluationError> for EvaluationErrorResponse {
    fn from(error: EvaluationError) -> Self {
        Self {
            domain: error.domain,
            reason: error.kind.code(),
            detail: error.detail,
        }
    }
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

fn log_message(msg: impl AsRef<str>) {
    println!(
        "[{}] {}",
        chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f"),
        msg.as_ref()
    );
}

async fn check_spf(Query(params): Query<SpfCheckParams>, checker: State<SpfChecker>) -> Response {
    let start = std::time::Instant::now();

    let params = SpfCheckParams {
        domain: normalize_domain(&params.domain),
        target: normalize_domain(&params.target),
    };

    if params.domain.is_empty() || params.target.is_empty() {
        let error = ErrorResponse {
            error: "INVALID_DOMAIN".to_string(),
        };

        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }

    let result = checker.check(&params.domain, &params.target).await;
    let CheckResult {
        result,
        error,
        visited,
        spf_record,
        included_domains,
    } = result;
    let elapsed_ms = start.elapsed().as_millis() as u64;

    let error_msg = error
        .as_ref()
        .map(|error| format!(", {error}"))
        .unwrap_or_default();
    log_message(format!(
        "Checked \"{}\" for \"{}\": {}{error_msg} ({elapsed_ms}ms)",
        params.domain,
        params.target,
        result.code()
    ));

    let response = SpfCheckResponse {
        result: result.code(),
        checked_domains: visited,
        domain: params.domain,
        target: params.target,
        elapsed_ms,
        spf_record,
        included_domains,
        error: error.map(Into::into),
    };

    (StatusCode::OK, Json(response)).into_response()
}

async fn health() -> StatusCode {
    StatusCode::OK
}

fn create_tokio_async_resolver() -> TokioAsyncResolver {
    let mut opts = ResolverOpts::default();
    opts.timeout = std::time::Duration::from_secs(2);
    opts.attempts = 2;
    TokioAsyncResolver::tokio(ResolverConfig::default(), opts)
}

fn app(checker: SpfChecker) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/check-spf", get(check_spf))
        .route("/ui", get(serve_ui))
        .with_state(checker)
}

fn parse_port(value: Option<&str>) -> Result<u16> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(DEFAULT_PORT),
        Some(v) => v
            .parse()
            .ok()
            .filter(|&port| port != 0)
            .with_context(|| format!("Invalid {PORT_ENV} \"{v}\", expected a port between 1 and 65535")),
    }
}

fn listen_addr_from_env() -> Result<SocketAddr> {
    let port = parse_port(std::env::var(PORT_ENV).ok().as_deref())?;
    Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
}

async fn serve_ui() -> Html<&'static str> {
    Html(include_str!("html/ui.html"))
}

#[tokio::main]
async fn main() -> Result<()> {
    log_message(format!("> {CARGO_PKG_NAME} v{CARGO_PKG_VERSION}"));

    let addr = listen_addr_from_env()?;

    log_message(format!("Listening on {}", addr));

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("Failed to bind to {addr}"))?;
    axum::serve(
        listener,
        app(SpfChecker::new(create_tokio_async_resolver())),
    )
    .await?;

    Ok(())
}

// https://github.com/tokio-rs/axum/blob/main/examples/testing/src/main.rs
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    #[test]
    fn port_defaults_when_unset_or_blank() {
        assert_eq!(parse_port(None).unwrap(), DEFAULT_PORT);
        assert_eq!(parse_port(Some("  ")).unwrap(), DEFAULT_PORT);
    }

    #[test]
    fn port_parses_valid_values() {
        assert_eq!(parse_port(Some("3000")).unwrap(), 3000);
        assert_eq!(parse_port(Some(" 65535 ")).unwrap(), 65535);
    }

    #[test]
    fn port_rejects_invalid_values() {
        assert!(parse_port(Some("0")).is_err());
        assert!(parse_port(Some("65536")).is_err());
        assert!(parse_port(Some("-1")).is_err());
        assert!(parse_port(Some("0.0.0.0:8080")).is_err());
        assert!(parse_port(Some("http")).is_err());
    }

    /// The real-world setups from the library tests: one customer including easybill by name,
    /// one redirecting to a flattened record that lists easybill's IP directly.
    async fn test_app() -> Router {
        let resolver = fake_dns::resolver_failing(
            fake_dns::Zone::from([
                (
                    "spf.easybill-mail.de",
                    vec![vec!["v=spf1 include:ipv4.spf.easybill-mail.de"]],
                ),
                (
                    "ipv4.spf.easybill-mail.de",
                    vec![vec!["v=spf1 ip4:167.235.178.61"]],
                ),
                (
                    "example.com",
                    vec![vec!["v=spf1 include:spf.easybill-mail.de ~all"]],
                ),
                (
                    "auc-online.de",
                    vec![vec!["v=spf1 redirect=auc-online.de.spf.hornetdmarc.com"]],
                ),
                (
                    "auc-online.de.spf.hornetdmarc.com",
                    vec![vec!["v=spf1 ip4:167.235.178.61 ~all"]],
                ),
                ("other.com", vec![vec!["v=spf1 ip4:192.0.2.10 -all"]]),
                (
                    "broken-before.example",
                    vec![vec![
                        "v=spf1 include:broken.example include:spf.easybill-mail.de -all",
                    ]],
                ),
                (
                    "broken-after.example",
                    vec![vec![
                        "v=spf1 include:spf.easybill-mail.de include:broken.example -all",
                    ]],
                ),
                (
                    "twice.example",
                    vec![
                        vec!["v=spf1 include:spf.easybill-mail.de -all"],
                        vec!["v=spf1 -all"],
                    ],
                ),
            ]),
            &["broken.example"],
        )
        .await;

        app(SpfChecker::new(resolver))
    }

    async fn get_json(uri: &str) -> (StatusCode, serde_json::Value) {
        let response = test_app()
            .await
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();

        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();

        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn test_check_spf_passes_by_include() {
        let (status, body) =
            get_json("/api/v1/check-spf?domain=example.com&target=spf.easybill-mail.de").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "pass");
        assert_eq!(body["domain"], "example.com");
        assert_eq!(body["target"], "spf.easybill-mail.de");
        assert_eq!(
            body["spf_record"],
            "v=spf1 include:spf.easybill-mail.de ~all"
        );
        assert_eq!(
            body["included_domains"],
            serde_json::json!(["spf.easybill-mail.de"])
        );
        assert_eq!(body["checked_domains"], 3);
        assert_eq!(body["error"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn test_check_spf_passes_by_ip() {
        let (status, body) =
            get_json("/api/v1/check-spf?domain=auc-online.de&target=spf.easybill-mail.de").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "pass");
        assert_eq!(body["included_domains"], serde_json::json!([]));
        assert_eq!(body["checked_domains"], 4);
    }

    #[tokio::test]
    async fn test_check_spf_fails_without_matching_network() {
        let (status, body) =
            get_json("/api/v1/check-spf?domain=other.com&target=spf.easybill-mail.de").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "fail");
    }

    #[tokio::test]
    async fn test_check_spf_normalizes_domains() {
        let (status, body) =
            get_json("/api/v1/check-spf?domain=%20Example.COM.&target=SPF.Easybill-Mail.de.").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "pass");
        assert_eq!(body["domain"], "example.com");
        assert_eq!(body["target"], "spf.easybill-mail.de");
    }

    #[tokio::test]
    async fn test_check_spf_rejects_empty_domains() {
        for uri in [
            "/api/v1/check-spf?domain=&target=spf.easybill-mail.de",
            "/api/v1/check-spf?domain=example.com&target=%20.%20",
        ] {
            let (status, body) = get_json(uri).await;

            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body["error"], "INVALID_DOMAIN");
        }
    }

    #[tokio::test]
    async fn test_check_spf_reports_unknown_domain_as_without_record() {
        let (status, body) =
            get_json("/api/v1/check-spf?domain=unknown.example&target=spf.easybill-mail.de").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "none");
        assert_eq!(body["spf_record"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn test_check_spf_reports_failing_include_before_the_target_as_temperror() {
        let (status, body) =
            get_json("/api/v1/check-spf?domain=broken-before.example&target=spf.easybill-mail.de")
                .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "temperror");
        assert_eq!(body["error"]["domain"], "broken.example");
        assert_eq!(body["error"]["reason"], "DNS_LOOKUP_FAILED");
    }

    #[tokio::test]
    async fn test_check_spf_ignores_failing_include_after_the_target() {
        let (status, body) =
            get_json("/api/v1/check-spf?domain=broken-after.example&target=spf.easybill-mail.de")
                .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "pass");
    }

    #[tokio::test]
    async fn test_check_spf_reports_multiple_records_as_permerror() {
        let (status, body) =
            get_json("/api/v1/check-spf?domain=twice.example&target=spf.easybill-mail.de").await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "permerror");
        assert_eq!(body["error"]["reason"], "MULTIPLE_SPF_RECORDS");
    }
}
