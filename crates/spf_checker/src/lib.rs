use async_trait::async_trait;
use decon_spf::mechanism::{Mechanism, ParsedMechanism, Qualifier};
use ipnetwork::IpNetwork;
use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use trust_dns_resolver::error::{ResolveError, ResolveErrorKind};
use trust_dns_resolver::proto::op::ResponseCode;
use trust_dns_resolver::TokioAsyncResolver;

/// Why the SPF record of a domain could not be fetched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    /// The lookup failed for a reason other than the record not existing, such as a timeout
    /// or a SERVFAIL from the domain's name server. Carries the resolver's error message.
    #[error("DNS_LOOKUP_FAILED: {0}")]
    Failed(String),
    /// The domain publishes more than one SPF record (RFC 7208, section 4.5).
    #[error("MULTIPLE_SPF_RECORDS")]
    MultipleSpfRecords,
}

/// Looks up SPF records. The seam between the SPF logic and DNS.
#[async_trait]
pub trait SpnResolver: Debug {
    /// Returns the single SPF record of `domain`, or `None` if the domain or its SPF record
    /// does not exist.
    async fn find_spf_record(&self, domain: &str) -> Result<Option<String>, LookupError>;
}

#[async_trait]
impl SpnResolver for TokioAsyncResolver {
    async fn find_spf_record(&self, domain: &str) -> Result<Option<String>, LookupError> {
        let response = match self.txt_lookup(domain).await {
            Ok(response) => response,
            Err(error) if is_missing_record(&error) => return Ok(None),
            Err(error) => return Err(LookupError::Failed(error.to_string())),
        };

        // A single TXT record may consist of several character-strings (each at most
        // 255 bytes); RFC 7208, section 3.3 requires joining them without a separator.
        let txt_records = response.iter().map(|record| {
            record
                .txt_data()
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk))
                .collect::<String>()
        });

        select_single_spf_record(txt_records)
    }
}

/// NXDOMAIN, or NOERROR without TXT records, answer authoritatively that there is no record.
/// SERVFAIL, REFUSED and the like are reported with the same error kind, but are failures.
fn is_missing_record(error: &ResolveError) -> bool {
    matches!(
        error.kind(),
        ResolveErrorKind::NoRecordsFound {
            response_code: ResponseCode::NXDomain | ResponseCode::NoError,
            ..
        }
    )
}

const SPF_VERSION: &str = "v=spf1";

fn is_spf_record(txt: &str) -> bool {
    let is_version = txt
        .get(..SPF_VERSION.len())
        .is_some_and(|version| version.eq_ignore_ascii_case(SPF_VERSION));
    let ends_version = txt
        .get(SPF_VERSION.len()..)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '));

    is_version && ends_version
}

/// Term names are case-insensitive (RFC 7208, section 4.6.1), but `decon-spf` only recognizes
/// lowercase ones. Values stay untouched, since macro letters are case-sensitive.
fn lowercase_term_names(record: &str) -> String {
    record
        .split_whitespace()
        .map(lowercase_term_name)
        .collect::<Vec<_>>()
        .join(" ")
}

fn lowercase_term_name(term: &str) -> String {
    if term.eq_ignore_ascii_case(SPF_VERSION) {
        return SPF_VERSION.to_owned();
    }

    let (name, value) = split_term_name(term);

    format!("{}{value}", name.to_ascii_lowercase())
}

fn select_single_spf_record(
    txt_records: impl IntoIterator<Item = String>,
) -> Result<Option<String>, LookupError> {
    let mut spf_records = txt_records.into_iter().filter(|txt| is_spf_record(txt));

    let first = spf_records.next();

    if spf_records.next().is_some() {
        return Err(LookupError::MultipleSpfRecords);
    }

    Ok(first)
}

/// A term of an SPF record that takes part in the evaluation, in record order.
#[derive(Debug, Clone, PartialEq)]
enum Term {
    Network {
        qualifier: Qualifier,
        network: IpNetwork,
    },
    Include {
        qualifier: Qualifier,
        domain: String,
    },
    All {
        qualifier: Qualifier,
    },
    /// `a`, `mx`, `ptr` or `exists`. Never matches, but counts towards the DNS lookup limit.
    Unevaluated,
}

#[derive(Debug, Default, PartialEq)]
struct SpfRecord {
    terms: Vec<Term>,
    redirect: Option<String>,
}

impl SpfRecord {
    /// https://datatracker.ietf.org/doc/html/rfc7208#section-6.1
    ///
    /// > Any "redirect" modifier MUST be ignored if there is an "all" mechanism anywhere in
    /// > the record.
    fn effective_redirect(&self) -> Option<&str> {
        let has_all = self
            .terms
            .iter()
            .any(|term| matches!(term, Term::All { .. }));

        self.redirect.as_deref().filter(|_| !has_all)
    }
}

/// Mechanisms that need DNS lookups the check does not perform.
const UNEVALUATED_MECHANISMS: [&str; 4] = ["a", "mx", "ptr", "exists"];

const QUALIFIERS: [char; 4] = ['+', '-', '~', '?'];

/// Parses the terms of a record and ignores every modifier but `redirect`, which RFC 7208
/// allows (`exp`) or requires (unknown modifiers, section 6). The values of unevaluated
/// mechanisms are not validated. Any other syntax error fails the whole record, as it does
/// for receivers (section 4.6).
fn parse_spf_record(record: &str) -> Result<SpfRecord, String> {
    let mut parsed = SpfRecord::default();

    for term in lowercase_term_names(record).split_whitespace().skip(1) {
        let (name, value) = split_term_name(term);

        if value.starts_with('=') {
            if !is_modifier_name(name) {
                return Err(format!("invalid modifier \"{term}\""));
            }

            if name == "redirect" {
                if parsed.redirect.is_some() {
                    return Err("redirect modifier occurs more than once".to_owned());
                }

                parsed.redirect = Some(normalize_domain(&parse_mechanism(term)?.raw()));
            }

            continue;
        }

        if UNEVALUATED_MECHANISMS.contains(&name.trim_start_matches(QUALIFIERS)) {
            parsed.terms.push(Term::Unevaluated);
            continue;
        }

        parsed.terms.push(parse_term(term)?);
    }

    Ok(parsed)
}

fn parse_term(term: &str) -> Result<Term, String> {
    let mechanism = match ParsedMechanism::from_str(term).map_err(|e| e.to_string())? {
        ParsedMechanism::TXT(mechanism) => mechanism,
        ParsedMechanism::IP(mechanism) => mechanism.into(),
    };
    let qualifier = *mechanism.qualifier();
    let kind = mechanism.kind();

    if kind.is_all() {
        Ok(Term::All { qualifier })
    } else if kind.is_include() {
        Ok(Term::Include {
            qualifier,
            domain: normalize_domain(&mechanism.raw()),
        })
    } else if kind.is_ip() {
        let network = IpNetwork::from_str(&mechanism.raw()).map_err(|e| e.to_string())?;
        Ok(Term::Network { qualifier, network })
    } else {
        Ok(Term::Unevaluated)
    }
}

fn parse_mechanism(term: &str) -> Result<Mechanism<String>, String> {
    Mechanism::<String>::from_str(term).map_err(|e| e.to_string())
}

/// Splits a term into its name and the rest, which starts with the separator `:`, `/` or `=`.
fn split_term_name(term: &str) -> (&str, &str) {
    term.split_at(term.find([':', '/', '=']).unwrap_or(term.len()))
}

/// `name = ALPHA *( ALPHA / DIGIT / "-" / "_" / "." )` (RFC 7208, section 12).
fn is_modifier_name(name: &str) -> bool {
    let mut chars = name.chars();

    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The result of an SPF evaluation (RFC 7208, section 2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfResult {
    Pass,
    Fail,
    SoftFail,
    Neutral,
    /// The checked domain publishes no SPF record.
    None,
    /// A record of the checked domain's chain is invalid, so receivers reject it permanently.
    PermError,
    /// A lookup failed or ran out of time, so the result may differ on the next attempt.
    TempError,
}

impl SpfResult {
    /// The machine-readable code of the result, e.g. `softfail`.
    pub fn code(self) -> &'static str {
        match self {
            SpfResult::Pass => "pass",
            SpfResult::Fail => "fail",
            SpfResult::SoftFail => "softfail",
            SpfResult::Neutral => "neutral",
            SpfResult::None => "none",
            SpfResult::PermError => "permerror",
            SpfResult::TempError => "temperror",
        }
    }
}

impl From<Qualifier> for SpfResult {
    fn from(qualifier: Qualifier) -> Self {
        match qualifier {
            Qualifier::Pass => SpfResult::Pass,
            Qualifier::Fail => SpfResult::Fail,
            Qualifier::SoftFail => SpfResult::SoftFail,
            Qualifier::Neutral => SpfResult::Neutral,
        }
    }
}

/// Why the evaluation ended in an error. See [`EvaluationError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// The lookup failed, e.g. with a timeout or a SERVFAIL.
    DnsLookupFailed,
    /// The time budget of the check ran out before the lookup finished.
    TimeBudgetExceeded,
    /// The domain publishes more than one SPF record (RFC 7208, section 4.5).
    MultipleSpfRecords,
    /// An `include:` or `redirect=` domain publishes no SPF record (sections 5.2 and 6.1).
    MissingSpfRecord,
    /// The record has a syntax error (section 4.6).
    SpfParseFailed,
    /// The evaluation needs more than 10 DNS lookups (section 4.6.4).
    LookupLimitExceeded,
    /// An `include:` or `redirect=` domain contains a macro (section 7). Receivers expand it
    /// with the sender's IP and address, which this check does not know, so it cannot tell
    /// whether the term matches. Only changing the record resolves this.
    UnsupportedMacro,
}

impl ErrorKind {
    /// The machine-readable code of the error, e.g. `DNS_LOOKUP_FAILED`.
    pub fn code(self) -> &'static str {
        match self {
            ErrorKind::DnsLookupFailed => "DNS_LOOKUP_FAILED",
            ErrorKind::TimeBudgetExceeded => "TIME_BUDGET_EXCEEDED",
            ErrorKind::MultipleSpfRecords => "MULTIPLE_SPF_RECORDS",
            ErrorKind::MissingSpfRecord => "MISSING_SPF_RECORD",
            ErrorKind::SpfParseFailed => "SPF_PARSE_FAILED",
            ErrorKind::LookupLimitExceeded => "DNS_LOOKUP_LIMIT_EXCEEDED",
            ErrorKind::UnsupportedMacro => "UNSUPPORTED_MACRO",
        }
    }

    /// The result receivers derive from the error: `temperror` for lookups that may succeed
    /// on the next attempt, `permerror` otherwise.
    pub fn result(self) -> SpfResult {
        match self {
            ErrorKind::DnsLookupFailed | ErrorKind::TimeBudgetExceeded => SpfResult::TempError,
            _ => SpfResult::PermError,
        }
    }
}

/// The error that ended the evaluation, at the domain whose record or lookup caused it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} at \"{domain}\": {detail}", kind.code())]
pub struct EvaluationError {
    pub domain: String,
    pub kind: ErrorKind,
    /// Human-readable details, such as the resolver or parser error.
    pub detail: String,
}

impl EvaluationError {
    fn new(domain: &str, kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            domain: domain.to_owned(),
            kind,
            detail: detail.into(),
        }
    }
}

#[derive(Debug)]
pub struct CheckResult {
    /// The result a receiver gets for mail sent from the target's IPs on behalf of the checked
    /// domain. With several IPs, the first result other than `pass` in evaluation order.
    pub result: SpfResult,
    /// The error behind a `permerror` or `temperror` result.
    pub error: Option<EvaluationError>,
    /// Number of SPF records looked up across the checked domain and the target.
    pub visited: usize,
    /// The top-level SPF record of the checked domain, if it publishes one.
    pub spf_record: Option<String>,
    /// The `include:` domains evaluated, in evaluation order. Includes after the deciding term
    /// are not evaluated, just as receivers do not.
    pub included_domains: Vec<String>,
}

pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4
///
/// > SPF implementations MUST limit the total number of those terms to 10
/// > during SPF evaluation, to avoid unreasonable load on the DNS.
const DNS_LOOKUP_LIMIT: usize = 10;

/// Default for [`SpfChecker::with_time_budget`]. Clients must wait longer than this for a
/// response, so a slow name server leads to a `temperror` instead of a client timeout.
pub const DEFAULT_TIME_BUDGET: Duration = Duration::from_secs(2);

fn network_contains(outer: &IpNetwork, inner: &IpNetwork) -> bool {
    match (outer, inner) {
        (IpNetwork::V4(outer), IpNetwork::V4(inner)) => {
            outer.prefix() <= inner.prefix() && outer.contains(inner.network())
        }
        (IpNetwork::V6(outer), IpNetwork::V6(inner)) => {
            outer.prefix() <= inner.prefix() && outer.contains(inner.network())
        }
        _ => false,
    }
}

/// What the evaluation is run for: a sending network of the target, or, if the target has
/// none, the target's name, which only an `include:` of the target (or `all`) matches.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Probe {
    Network(IpNetwork),
    ByName,
}

impl Probe {
    fn is_in(self, network: &IpNetwork) -> bool {
        match self {
            Probe::Network(probe) => network_contains(network, &probe),
            Probe::ByName => false,
        }
    }
}

type Verdicts = Vec<(Probe, Qualifier)>;

/// The first result other than `pass`, as that is what a receiver gets for that network.
fn summarize(verdicts: &Verdicts) -> SpfResult {
    verdicts
        .iter()
        .find(|(_, qualifier)| !qualifier.is_pass())
        .map_or(SpfResult::Pass, |(_, qualifier)| (*qualifier).into())
}

/// `%` only occurs in a domain-spec as the start of a macro (RFC 7208, section 7.1).
fn has_macro(domain: &str) -> bool {
    domain.contains('%')
}

fn parse_record(domain: &str, record: &str) -> Result<SpfRecord, EvaluationError> {
    parse_spf_record(record)
        .map_err(|detail| EvaluationError::new(domain, ErrorKind::SpfParseFailed, detail))
}

/// The state of one check: lookups are cached, so a domain reached twice is queried once.
struct Evaluation {
    resolver: Arc<dyn SpnResolver + Send + Sync + 'static>,
    target: String,
    deadline: Instant,
    time_budget: Duration,
    records: HashMap<String, Option<String>>,
    queried: usize,
    lookups: usize,
    included_domains: Vec<String>,
}

impl Evaluation {
    async fn fetch(&mut self, domain: &str) -> Result<Option<String>, EvaluationError> {
        if let Some(record) = self.records.get(domain) {
            return Ok(record.clone());
        }

        self.queried += 1;

        let lookup =
            tokio::time::timeout_at(self.deadline, self.resolver.find_spf_record(domain)).await;

        let record = match lookup {
            Ok(Ok(record)) => record,
            Ok(Err(LookupError::MultipleSpfRecords)) => {
                return Err(EvaluationError::new(
                    domain,
                    ErrorKind::MultipleSpfRecords,
                    "more than one SPF record",
                ));
            }
            Ok(Err(LookupError::Failed(detail))) => {
                return Err(EvaluationError::new(
                    domain,
                    ErrorKind::DnsLookupFailed,
                    detail,
                ));
            }
            Err(_) => {
                let detail = format!("no answer within {}ms", self.time_budget.as_millis());
                return Err(EvaluationError::new(
                    domain,
                    ErrorKind::TimeBudgetExceeded,
                    detail,
                ));
            }
        };

        self.records.insert(domain.to_owned(), record.clone());

        Ok(record)
    }

    /// Collects the target's pass-qualified networks, ignoring their order. The target is
    /// expected to list the networks a sending service uses, so its terms are not evaluated
    /// like the checked domain's.
    async fn resolve_target_networks(&mut self) -> Result<Vec<IpNetwork>, EvaluationError> {
        let mut networks = Vec::new();
        let mut visited = HashSet::new();
        let mut to_visit = vec![self.target.clone()];

        while let Some(domain) = to_visit.pop() {
            if !visited.insert(domain.clone()) {
                continue;
            }

            // The lookup of the target itself does not count towards the limit.
            if visited.len() > DNS_LOOKUP_LIMIT + 1 {
                return Err(self.lookup_limit_error(&domain));
            }

            let Some(text) = self.fetch(&domain).await? else {
                continue;
            };
            let record = parse_record(&domain, &text)?;

            for term in &record.terms {
                match term {
                    Term::Network {
                        qualifier: Qualifier::Pass,
                        network,
                    } => networks.push(*network),
                    Term::Include {
                        qualifier: Qualifier::Pass,
                        domain,
                    } => to_visit.push(domain.clone()),
                    _ => {}
                }
            }

            to_visit.extend(record.effective_redirect().map(str::to_owned));
        }

        Ok(networks)
    }

    fn lookup_limit_error(&self, domain: &str) -> EvaluationError {
        EvaluationError::new(
            domain,
            ErrorKind::LookupLimitExceeded,
            format!("more than {DNS_LOOKUP_LIMIT} DNS lookups"),
        )
    }

    fn count_lookup(&mut self, domain: &str) -> Result<(), EvaluationError> {
        self.lookups += 1;

        if self.lookups > DNS_LOOKUP_LIMIT {
            return Err(self.lookup_limit_error(domain));
        }

        Ok(())
    }

    /// Evaluates the checked domain. Returns its record, if any, and the result.
    async fn evaluate_root(
        &mut self,
        domain: &str,
        probes: Vec<Probe>,
    ) -> (Option<String>, Result<SpfResult, EvaluationError>) {
        let text = match self.fetch(domain).await {
            Ok(Some(text)) => text,
            Ok(None) => return (None, Ok(SpfResult::None)),
            Err(error) => return (None, Err(error)),
        };

        let result = match parse_record(domain, &text) {
            Ok(record) => self
                .evaluate_record(domain, &record, probes, true)
                .await
                .map(|verdicts| summarize(&verdicts)),
            Err(error) => Err(error),
        };

        (Some(text), result)
    }

    /// Evaluates an `include:` or `redirect=` domain, which must publish a record.
    async fn evaluate_domain(
        &mut self,
        domain: &str,
        probes: Vec<Probe>,
        stop_at_first_non_pass: bool,
    ) -> Result<Verdicts, EvaluationError> {
        if has_macro(domain) {
            return Err(EvaluationError::new(
                domain,
                ErrorKind::UnsupportedMacro,
                "macros are not expanded",
            ));
        }

        let text = self.fetch(domain).await?.ok_or_else(|| {
            EvaluationError::new(domain, ErrorKind::MissingSpfRecord, "no SPF record")
        })?;
        let record = parse_record(domain, &text)?;

        self.evaluate_record(domain, &record, probes, stop_at_first_non_pass)
            .await
    }

    /// Evaluates the terms left to right, as receivers do (RFC 7208, section 4.6.2): the first
    /// term that matches a probe decides its result, later terms are not evaluated for it.
    /// Probes no term matches get the redirect's result, or `neutral` (section 4.7).
    ///
    /// With `stop_at_first_non_pass`, the evaluation ends as soon as one probe gets a result
    /// other than `pass`, since the overall result is then decided.
    fn evaluate_record<'a>(
        &'a mut self,
        domain: &'a str,
        record: &'a SpfRecord,
        mut pending: Vec<Probe>,
        stop_at_first_non_pass: bool,
    ) -> Pin<Box<dyn Future<Output = Result<Verdicts, EvaluationError>> + Send + 'a>> {
        Box::pin(async move {
            let mut verdicts = Verdicts::new();

            for term in &record.terms {
                if pending.is_empty() {
                    break;
                }

                let (qualifier, matched) = match term {
                    Term::Network { qualifier, network } => {
                        let (matched, rest) =
                            pending.into_iter().partition(|probe| probe.is_in(network));
                        pending = rest;
                        (*qualifier, matched)
                    }
                    Term::All { qualifier } => (*qualifier, std::mem::take(&mut pending)),
                    Term::Unevaluated => {
                        self.count_lookup(domain)?;
                        continue;
                    }
                    Term::Include {
                        qualifier,
                        domain: included,
                    } => {
                        self.count_lookup(domain)?;
                        self.included_domains.push(included.clone());

                        if *included == self.target {
                            (*qualifier, std::mem::take(&mut pending))
                        } else {
                            let passed: Vec<Probe> = self
                                .evaluate_domain(included, pending.clone(), false)
                                .await?
                                .into_iter()
                                .filter(|(_, result)| result.is_pass())
                                .map(|(probe, _)| probe)
                                .collect();
                            pending.retain(|probe| !passed.contains(probe));
                            (*qualifier, passed)
                        }
                    }
                };

                let decides_non_pass = !qualifier.is_pass() && !matched.is_empty();
                verdicts.extend(matched.into_iter().map(|probe| (probe, qualifier)));

                if stop_at_first_non_pass && decides_non_pass {
                    return Ok(verdicts);
                }
            }

            if pending.is_empty() {
                return Ok(verdicts);
            }

            match record.effective_redirect() {
                Some(redirect) => {
                    self.count_lookup(domain)?;
                    let redirected = self
                        .evaluate_domain(redirect, pending, stop_at_first_non_pass)
                        .await?;
                    verdicts.extend(redirected);
                }
                None => {
                    verdicts.extend(pending.into_iter().map(|probe| (probe, Qualifier::Neutral)))
                }
            }

            Ok(verdicts)
        })
    }
}

/// A failure on the target's side leaves the result open, unless the checked domain passes by
/// including the target by name, has no record, or fails with an error of its own.
fn conclude(
    result: Result<SpfResult, EvaluationError>,
    target_error: Option<EvaluationError>,
) -> (SpfResult, Option<EvaluationError>) {
    match (result, target_error) {
        (Err(error), _) => (error.kind.result(), Some(error)),
        (Ok(result @ (SpfResult::Pass | SpfResult::None)), _) => (result, None),
        (Ok(_), Some(target_error)) => (SpfResult::TempError, Some(target_error)),
        (Ok(result), None) => (result, None),
    }
}

#[derive(Clone, Debug)]
pub struct SpfChecker {
    resolver: Arc<dyn SpnResolver + Send + Sync + 'static>,
    time_budget: Duration,
}

impl SpfChecker {
    /// Creates a checker that looks up records with `resolver` and gives up on lookups after
    /// [`DEFAULT_TIME_BUDGET`].
    pub fn new<R>(resolver: R) -> Self
    where
        R: SpnResolver + Send + Sync + 'static,
    {
        Self {
            resolver: Arc::new(resolver),
            time_budget: DEFAULT_TIME_BUDGET,
        }
    }

    /// Sets the time a single check may spend on lookups, for the target and the checked
    /// domain together. A lookup not answered in time ends the check with a `temperror`.
    pub fn with_time_budget(mut self, time_budget: Duration) -> Self {
        self.time_budget = time_budget;
        self
    }

    /// Checks whether `root_domain` authorizes all sending IPs of `target`, by evaluating the
    /// SPF record of `root_domain` for them the way receivers do.
    pub async fn check(&self, root_domain: &str, target: &str) -> CheckResult {
        let root_domain = normalize_domain(root_domain);
        let mut evaluation = Evaluation {
            resolver: Arc::clone(&self.resolver),
            target: normalize_domain(target),
            deadline: Instant::now() + self.time_budget,
            time_budget: self.time_budget,
            records: HashMap::new(),
            queried: 0,
            lookups: 0,
            included_domains: Vec::new(),
        };

        let target_networks = evaluation.resolve_target_networks().await;
        let probes = match &target_networks {
            Ok(networks) if !networks.is_empty() => {
                networks.iter().copied().map(Probe::Network).collect()
            }
            _ => vec![Probe::ByName],
        };

        let (spf_record, result) = evaluation.evaluate_root(&root_domain, probes).await;
        let (result, error) = conclude(result, target_networks.err());

        CheckResult {
            result,
            error,
            visited: evaluation.queried,
            spf_record,
            included_domains: evaluation.included_domains,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use async_trait::async_trait;
    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    struct MockResolver {
        records: Arc<Mutex<HashMap<String, String>>>,
        failing_domains: Arc<Mutex<HashSet<String>>>,
        multiple_records_domains: Arc<Mutex<HashSet<String>>>,
        slow_domains: Arc<Mutex<HashSet<String>>>,
    }

    impl MockResolver {
        fn new() -> Self {
            Self {
                records: Arc::new(Mutex::new(HashMap::new())),
                failing_domains: Arc::new(Mutex::new(HashSet::new())),
                multiple_records_domains: Arc::new(Mutex::new(HashSet::new())),
                slow_domains: Arc::new(Mutex::new(HashSet::new())),
            }
        }

        fn add_record(&self, domain: &str, spf_record: &str) {
            let mut records = self.records.lock().unwrap();
            records.insert(domain.to_string(), spf_record.to_owned());
        }

        fn fail_lookup(&self, domain: &str) {
            let mut failing_domains = self.failing_domains.lock().unwrap();
            failing_domains.insert(domain.to_string());
        }

        fn publish_multiple_records(&self, domain: &str) {
            let mut multiple_records_domains = self.multiple_records_domains.lock().unwrap();
            multiple_records_domains.insert(domain.to_string());
        }

        /// The lookup answers only after a minute, far beyond any time budget.
        fn answer_slowly(&self, domain: &str) {
            let mut slow_domains = self.slow_domains.lock().unwrap();
            slow_domains.insert(domain.to_string());
        }
    }

    #[async_trait]
    impl SpnResolver for MockResolver {
        async fn find_spf_record(&self, domain: &str) -> Result<Option<String>, LookupError> {
            let is_slow = self.slow_domains.lock().unwrap().contains(domain);
            if is_slow {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }

            if self.failing_domains.lock().unwrap().contains(domain) {
                return Err(LookupError::Failed("SERVFAIL".to_owned()));
            }

            if self
                .multiple_records_domains
                .lock()
                .unwrap()
                .contains(domain)
            {
                return Err(LookupError::MultipleSpfRecords);
            }

            let records = self.records.lock().expect("mutex poisoned");
            Ok(records.get(domain).cloned())
        }
    }

    fn error_of(result: &CheckResult) -> Option<(&str, ErrorKind)> {
        result
            .error
            .as_ref()
            .map(|error| (error.domain.as_str(), error.kind))
    }

    fn txt_records(records: &[&str]) -> Vec<String> {
        records.iter().map(|record| record.to_string()).collect()
    }

    #[test]
    fn test_select_single_spf_record_among_other_txt_records() {
        let records = txt_records(&[
            "google-site-verification=abc123",
            "v=spf1 include:spf.easybill-mail.de ~all",
            "MS=ms12345678",
        ]);

        let result = select_single_spf_record(records).unwrap();

        assert_eq!(
            result,
            Some("v=spf1 include:spf.easybill-mail.de ~all".to_string())
        );
    }

    #[test]
    fn test_select_single_spf_record_without_spf_record() {
        let records = txt_records(&["google-site-verification=abc123"]);

        let result = select_single_spf_record(records).unwrap();

        assert_eq!(result, None);
    }

    #[test]
    fn test_select_single_spf_record_rejects_multiple_spf_records() {
        let records = txt_records(&[
            "v=spf1 include:_spf.google.com ~all",
            "v=spf1 include:spf.easybill-mail.de ~all",
        ]);

        let error = select_single_spf_record(records).unwrap_err();

        assert_eq!(error.to_string(), "MULTIPLE_SPF_RECORDS");
    }

    #[test]
    fn test_select_single_spf_record_ignores_other_versions() {
        let records = txt_records(&["v=spf10 ip4:192.0.2.1", "v=spf1 ip4:192.0.2.2 -all"]);

        let result = select_single_spf_record(records).unwrap();

        assert_eq!(result, Some("v=spf1 ip4:192.0.2.2 -all".to_string()));
    }

    #[test]
    fn test_select_single_spf_record_accepts_uppercase_version() {
        let records = txt_records(&["V=SPF1 include:spf.easybill-mail.de -all"]);

        let result = select_single_spf_record(records).unwrap();

        assert_eq!(
            result,
            Some("V=SPF1 include:spf.easybill-mail.de -all".to_string())
        );
    }

    #[test]
    fn test_lowercase_term_names_keeps_values() {
        let cases = [
            ("V=SPF1 -ALL", "v=spf1 -all"),
            (
                "v=spf1 IP4:192.0.2.10 ip6:2001:DB8::10",
                "v=spf1 ip4:192.0.2.10 ip6:2001:DB8::10",
            ),
            (
                "v=spf1 ~Include:SPF.Example.com",
                "v=spf1 ~include:SPF.Example.com",
            ),
            (
                "v=spf1 A/24 MX:Example.com/24",
                "v=spf1 a/24 mx:Example.com/24",
            ),
            (
                "v=spf1 Redirect=_SPF.Example.com",
                "v=spf1 redirect=_SPF.Example.com",
            ),
            (
                "v=spf1 EXISTS:%{I}.%{d}.Example.com",
                "v=spf1 exists:%{I}.%{d}.Example.com",
            ),
        ];

        for (record, expected) in cases {
            assert_eq!(lowercase_term_names(record), expected, "record: {record}");
        }
    }

    #[test]
    fn test_select_single_spf_record_accepts_bare_version() {
        let records = txt_records(&["v=spf1"]);

        let result = select_single_spf_record(records).unwrap();

        assert_eq!(result, Some("v=spf1".to_string()));
    }

    #[test]
    fn test_normalize_domain() {
        assert_eq!(
            normalize_domain(" SPF.Easybill-Mail.de. "),
            "spf.easybill-mail.de"
        );
        assert_eq!(normalize_domain("example.com"), "example.com");
        assert_eq!(normalize_domain(" . "), "");
    }

    async fn check(mock_resolver: &MockResolver, root_domain: &str, target: &str) -> CheckResult {
        SpfChecker::new(mock_resolver.clone())
            .check(root_domain, target)
            .await
    }

    /// The target publishes the single network 192.0.2.10.
    fn resolver_with_target() -> MockResolver {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record("target.com", "v=spf1 ip4:192.0.2.10 -all");
        mock_resolver
    }

    #[tokio::test]
    async fn test_target_included_by_name_passes() {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record("example.com", "v=spf1 include:mail.easybill.de ~all");

        let result = check(&mock_resolver, "example.com", "mail.easybill.de").await;

        assert_eq!(result.result, SpfResult::Pass);
        assert_eq!(result.visited, 2);
        assert_eq!(
            result.spf_record,
            Some("v=spf1 include:mail.easybill.de ~all".to_string()),
        );
        assert_eq!(result.included_domains, ["mail.easybill.de"]);
        assert_eq!(result.error, None);
    }

    #[tokio::test]
    async fn test_other_include_falls_through_to_all() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record("example.com", "v=spf1 include:_spf.other.com ~all");
        mock_resolver.add_record("_spf.other.com", "v=spf1 ip4:198.51.100.1 -all");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::SoftFail);
        assert_eq!(result.visited, 3);
        assert_eq!(result.included_domains, ["_spf.other.com"]);
    }

    #[tokio::test]
    async fn test_target_included_by_name_in_redirected_record_passes() {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record("example.com", "v=spf1 redirect=spf.easybill-mail.de");
        mock_resolver.add_record(
            "spf.easybill-mail.de",
            "v=spf1 include:mail.easybill.de ~all",
        );

        let result = check(&mock_resolver, "example.com", "mail.easybill.de").await;

        assert_eq!(result.result, SpfResult::Pass);
        assert_eq!(result.visited, 3);
    }

    #[tokio::test]
    async fn test_target_ip_listed_in_redirected_record_passes() {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record(
            "spf.easybill-mail.de",
            "v=spf1 include:ipv4.spf.easybill-mail.de",
        );
        mock_resolver.add_record("ipv4.spf.easybill-mail.de", "v=spf1 ip4:167.235.178.61");
        mock_resolver.add_record(
            "auc-online.de",
            "v=spf1 redirect=auc-online.de.spf.hornetdmarc.com",
        );
        mock_resolver.add_record(
            "auc-online.de.spf.hornetdmarc.com",
            "v=spf1 ip4:167.235.178.61 ~all",
        );

        let result = check(&mock_resolver, "auc-online.de", "spf.easybill-mail.de").await;

        assert_eq!(result.result, SpfResult::Pass);
        assert_eq!(result.visited, 4);
        assert_eq!(result.included_domains, Vec::<String>::new());
    }

    #[tokio::test]
    async fn test_target_ip4_and_ip6_covered_through_nested_includes_pass() {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record("target.com", "v=spf1 ip4:192.0.2.10 ip6:2001:db8::10 -all");
        mock_resolver.add_record("example.com", "v=spf1 include:_spf.example.com ~all");
        mock_resolver.add_record(
            "_spf.example.com",
            "v=spf1 include:_v6.example.com ip4:192.0.2.10",
        );
        mock_resolver.add_record("_v6.example.com", "v=spf1 ip6:2001:db8::10");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
    }

    #[tokio::test]
    async fn test_coverage_by_networks() {
        let cases = [
            (
                "ip4:192.0.2.10 ip4:192.0.2.20",
                "ip4:192.0.2.10",
                SpfResult::SoftFail,
            ),
            (
                "ip4:192.0.2.10 ip4:192.0.2.64/28 ip6:2001:db8:1::/64",
                "ip4:192.0.2.0/24 ip6:2001:db8::/32",
                SpfResult::Pass,
            ),
            ("ip4:192.0.2.0/24", "ip4:192.0.2.10", SpfResult::SoftFail),
            (
                "ip6:::ffff:192.0.2.10",
                "ip4:0.0.0.0/0",
                SpfResult::SoftFail,
            ),
        ];

        for (target_networks, root_networks, expected) in cases {
            let mock_resolver = MockResolver::new();
            mock_resolver.add_record("target.com", &format!("v=spf1 {target_networks} -all"));
            mock_resolver.add_record("example.com", &format!("v=spf1 {root_networks} ~all"));

            let result = check(&mock_resolver, "example.com", "target.com").await;

            assert_eq!(
                result.result, expected,
                "{root_networks} for {target_networks}"
            );
        }
    }

    #[tokio::test]
    async fn test_first_matching_term_decides() {
        let cases = [
            ("-all include:target.com", SpfResult::Fail),
            ("~ip4:192.0.2.10 ip4:192.0.2.10 -all", SpfResult::SoftFail),
            (
                "ip4:192.0.2.10 -all include:_missing.example.com",
                SpfResult::Pass,
            ),
            ("?include:target.com +all", SpfResult::Neutral),
            ("ip4:198.51.100.1", SpfResult::Neutral),
        ];

        for (terms, expected) in cases {
            let mock_resolver = resolver_with_target();
            mock_resolver.add_record("example.com", &format!("v=spf1 {terms}"));

            let result = check(&mock_resolver, "example.com", "target.com").await;

            assert_eq!(result.result, expected, "{terms}");
        }
    }

    #[tokio::test]
    async fn test_include_without_pass_result_does_not_match() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:_other.example.com include:target.com -all",
        );
        mock_resolver.add_record("_other.example.com", "v=spf1 ~ip4:192.0.2.10 -all");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
    }

    #[tokio::test]
    async fn test_include_of_part_of_the_target_does_not_cover_the_rest() {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record(
            "target.com",
            "v=spf1 include:ipv4.target.com include:ipv6.target.com ~all",
        );
        mock_resolver.add_record("ipv4.target.com", "v=spf1 ip4:192.0.2.10 ~all");
        mock_resolver.add_record("ipv6.target.com", "v=spf1 ip6:2001:db8::/64 ~all");
        mock_resolver.add_record("example.com", "v=spf1 include:ipv4.target.com -all");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Fail);
        assert_eq!(result.visited, 4);
    }

    #[tokio::test]
    async fn test_redirect_ignored_when_all_present() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record("example.com", "v=spf1 redirect=_spf.example.com ~all");
        mock_resolver.add_record("_spf.example.com", "v=spf1 ip4:192.0.2.10");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::SoftFail);
    }

    #[tokio::test]
    async fn test_target_without_networks_passes_only_by_name() {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record("target.com", "v=spf1 a mx -all");
        mock_resolver.add_record("example.com", "v=spf1 a mx ~all");
        mock_resolver.add_record("named.example.com", "v=spf1 a include:target.com ~all");

        let without_name = check(&mock_resolver, "example.com", "target.com").await;
        let by_name = check(&mock_resolver, "named.example.com", "target.com").await;

        assert_eq!(without_name.result, SpfResult::SoftFail);
        assert_eq!(by_name.result, SpfResult::Pass);
    }

    #[tokio::test]
    async fn test_input_domains_are_normalized() {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record("example.com", "v=spf1 include:spf.easybill-mail.de ~all");

        let result = check(&mock_resolver, " Example.COM. ", "SPF.easybill-mail.de.").await;

        assert_eq!(result.result, SpfResult::Pass);
    }

    #[tokio::test]
    async fn test_domains_in_records_are_normalized() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record("spf.easybill-mail.de", "v=spf1 ip4:198.51.100.1 -all");
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:SPF.Easybill-Mail.de. redirect=_SPF.Example.com.",
        );
        mock_resolver.add_record("_spf.example.com", "v=spf1 ip4:192.0.2.10 ~all");

        let by_name = check(&mock_resolver, "example.com", "spf.easybill-mail.de").await;
        let by_ip = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(by_name.result, SpfResult::Pass);
        assert_eq!(by_name.included_domains, ["spf.easybill-mail.de"]);
        assert_eq!(by_ip.result, SpfResult::Pass);
    }

    #[tokio::test]
    async fn test_evaluation_stops_at_the_first_match() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:_a.example.com include:_b.example.com ~all",
        );
        mock_resolver.add_record("_a.example.com", "v=spf1 ip4:192.0.2.10");
        mock_resolver.add_record("_b.example.com", "v=spf1 ip4:192.0.2.10");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
        assert_eq!(result.visited, 3);
        assert_eq!(result.included_domains, ["_a.example.com"]);
    }

    #[tokio::test]
    async fn test_domain_reached_twice_is_looked_up_once() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:_a.example.com include:_b.example.com ~all",
        );
        mock_resolver.add_record("_a.example.com", "v=spf1 include:_shared.example.com -all");
        mock_resolver.add_record(
            "_b.example.com",
            "v=spf1 include:_shared.example.com ip4:192.0.2.10",
        );
        mock_resolver.add_record("_shared.example.com", "v=spf1 ip4:198.51.100.1");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
        assert_eq!(result.visited, 5);
        assert_eq!(
            result.included_domains,
            [
                "_a.example.com",
                "_shared.example.com",
                "_b.example.com",
                "_shared.example.com",
            ]
        );
    }

    #[tokio::test]
    async fn test_domain_without_record_is_none() {
        let mock_resolver = resolver_with_target();

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::None);
        assert_eq!(result.spf_record, None);
    }

    #[tokio::test]
    async fn test_lookup_failure_of_domain_is_temperror() {
        let mock_resolver = resolver_with_target();
        mock_resolver.fail_lookup("example.com");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::TempError);
        assert_eq!(result.spf_record, None);
        assert_eq!(
            error_of(&result),
            Some(("example.com", ErrorKind::DnsLookupFailed))
        );
    }

    #[tokio::test]
    async fn test_lookup_failure_of_target_leaves_the_result_open() {
        let mock_resolver = MockResolver::new();
        mock_resolver.fail_lookup("target.com");
        mock_resolver.add_record("example.com", "v=spf1 ip4:192.0.2.10 ~all");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::TempError);
        assert_eq!(
            error_of(&result),
            Some(("target.com", ErrorKind::DnsLookupFailed))
        );
    }

    #[tokio::test]
    async fn test_target_included_by_name_passes_despite_its_lookup_failure() {
        let mock_resolver = MockResolver::new();
        mock_resolver.fail_lookup("target.com");
        mock_resolver.add_record("example.com", "v=spf1 include:target.com -all");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
        assert_eq!(result.error, None);
    }

    #[tokio::test]
    async fn test_failing_include_before_the_target_is_temperror() {
        let mock_resolver = resolver_with_target();
        mock_resolver.fail_lookup("_broken.example.com");
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:_broken.example.com include:target.com -all",
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::TempError);
        assert_eq!(
            error_of(&result),
            Some(("_broken.example.com", ErrorKind::DnsLookupFailed))
        );
    }

    #[tokio::test]
    async fn test_broken_includes_after_the_match_are_not_evaluated() {
        let mock_resolver = resolver_with_target();
        mock_resolver.fail_lookup("_failing.example.com");
        mock_resolver.publish_multiple_records("_twice.example.com");
        mock_resolver.add_record("_invalid.example.com", "v=spf1 ip4:300.0.0.1");
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:target.com include:_failing.example.com \
             include:_twice.example.com include:_invalid.example.com include:_missing.example.com -all",
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
        assert_eq!(result.visited, 2);
    }

    #[tokio::test]
    async fn test_broken_includes_before_the_match_are_permerrors() {
        let cases = [
            ("_invalid.example.com", ErrorKind::SpfParseFailed),
            ("_twice.example.com", ErrorKind::MultipleSpfRecords),
            ("_missing.example.com", ErrorKind::MissingSpfRecord),
        ];

        for (include, expected) in cases {
            let mock_resolver = resolver_with_target();
            mock_resolver.publish_multiple_records("_twice.example.com");
            mock_resolver.add_record("_invalid.example.com", "v=spf1 ip4:300.0.0.1");
            mock_resolver.add_record(
                "example.com",
                &format!("v=spf1 include:{include} ip4:192.0.2.10 -all"),
            );

            let result = check(&mock_resolver, "example.com", "target.com").await;

            assert_eq!(result.result, SpfResult::PermError, "{include}");
            assert_eq!(error_of(&result), Some((include, expected)));
        }
    }

    #[tokio::test]
    async fn test_macro_include_or_redirect_before_the_match_is_permerror() {
        let cases = [
            "include:%{ir}.%{v}.%{d}.spf.has.pphosted.com include:target.com -all",
            "redirect=%{d}._spf.example.com",
        ];

        for terms in cases {
            let mock_resolver = resolver_with_target();
            mock_resolver.add_record("example.com", &format!("v=spf1 {terms}"));

            let result = check(&mock_resolver, "example.com", "target.com").await;

            assert_eq!(result.result, SpfResult::PermError, "{terms}");
            assert_eq!(
                result.error.map(|error| error.kind),
                Some(ErrorKind::UnsupportedMacro)
            );
            assert_eq!(result.visited, 2, "{terms}");
        }
    }

    #[tokio::test]
    async fn test_macro_include_after_the_match_is_not_evaluated() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:target.com include:%{ir}.%{v}.%{d}.spf.has.pphosted.com -all",
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
    }

    #[tokio::test]
    async fn test_definitive_result_is_kept_despite_later_errors() {
        let mock_resolver = MockResolver::new();
        mock_resolver.add_record("target.com", "v=spf1 ip4:192.0.2.10 ip4:192.0.2.20 -all");
        mock_resolver.fail_lookup("_broken.example.com");
        mock_resolver.add_record(
            "example.com",
            "v=spf1 ~ip4:192.0.2.10 include:_broken.example.com -all",
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::SoftFail);
    }

    #[tokio::test]
    async fn test_typo_fails_the_whole_record_like_receivers_do() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:target.com inlcude:_spf.google.com -all",
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::PermError);
        assert_eq!(
            result.spf_record,
            Some("v=spf1 include:target.com inlcude:_spf.google.com -all".to_string())
        );
        assert_eq!(
            error_of(&result),
            Some(("example.com", ErrorKind::SpfParseFailed))
        );
    }

    #[tokio::test]
    async fn test_multiple_records_of_domain_are_permerror() {
        let mock_resolver = resolver_with_target();
        mock_resolver.publish_multiple_records("example.com");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::PermError);
        assert_eq!(
            error_of(&result),
            Some(("example.com", ErrorKind::MultipleSpfRecords))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_lookup_beyond_the_time_budget_is_temperror() {
        let mock_resolver = resolver_with_target();
        mock_resolver.answer_slowly("_slow.example.com");
        mock_resolver.add_record("_slow.example.com", "v=spf1 ip4:192.0.2.10");
        mock_resolver.add_record("example.com", "v=spf1 include:_slow.example.com -all");

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::TempError);
        assert_eq!(
            error_of(&result),
            Some(("_slow.example.com", ErrorKind::TimeBudgetExceeded))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_target_included_before_a_slow_include_passes() {
        let mock_resolver = resolver_with_target();
        mock_resolver.answer_slowly("_slow.example.com");
        mock_resolver.add_record(
            "example.com",
            "v=spf1 include:target.com include:_slow.example.com -all",
        );

        let result = SpfChecker::new(mock_resolver)
            .with_time_budget(Duration::from_millis(100))
            .check("example.com", "target.com")
            .await;

        assert_eq!(result.result, SpfResult::Pass);
    }

    #[tokio::test]
    async fn test_unevaluated_terms_never_match() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record(
            "example.com",
            "v=spf1 a:%{d}.example.com mx/24//64 ptr exists:%{i}._spf.example.com \
             include:target.com -all exp=explain._spf.%{d} ra=postmaster rp=100 foo=bar",
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
    }

    #[tokio::test]
    async fn test_record_longer_than_1024_characters_is_evaluated() {
        let networks: Vec<String> = (0..100).map(|i| format!("ip4:10.0.{i}.0/24")).collect();
        let record = format!("v=spf1 {} include:target.com -all", networks.join(" "));
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record("example.com", &record);

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert!(record.len() > 1024);
        assert_eq!(result.result, SpfResult::Pass);
    }

    #[test]
    fn test_parse_spf_record_rejects_permerrors() {
        let records = [
            "v=spf1 ip4:300.0.0.1",
            "v=spf1 ip4:192.0.2.0/33",
            "v=spf1 ip4:2001:db8::1",
            "v=spf1 include:",
            "v=spf1 inlcude:spf.example.com",
            "v=spf1 redirect=a.example.com redirect=b.example.com",
            "v=spf1 1foo=bar",
        ];

        for record in records {
            assert!(parse_spf_record(record).is_err(), "record: {record}");
        }
    }

    #[test]
    fn test_parse_spf_record_keeps_terms_in_order() {
        let record = parse_spf_record(
            "v=spf1 ip4:192.0.2.10 ~ip4:192.0.2.20 MX include:A.example.com \
             -include:b.example.com redirect=C.example.com exp=explain.example.com ~all",
        )
        .unwrap();

        assert_eq!(
            record,
            SpfRecord {
                terms: vec![
                    Term::Network {
                        qualifier: Qualifier::Pass,
                        network: IpNetwork::from_str("192.0.2.10").unwrap(),
                    },
                    Term::Network {
                        qualifier: Qualifier::SoftFail,
                        network: IpNetwork::from_str("192.0.2.20").unwrap(),
                    },
                    Term::Unevaluated,
                    Term::Include {
                        qualifier: Qualifier::Pass,
                        domain: "a.example.com".to_string(),
                    },
                    Term::Include {
                        qualifier: Qualifier::Fail,
                        domain: "b.example.com".to_string(),
                    },
                    Term::All {
                        qualifier: Qualifier::SoftFail,
                    },
                ],
                redirect: Some("c.example.com".to_string()),
            }
        );
        assert_eq!(record.effective_redirect(), None);
    }

    #[tokio::test]
    async fn test_uppercase_terms_are_evaluated() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record(
            "example.com",
            "v=spf1 A MX IP4:192.0.2.10 Include:_spf.example.com -ALL",
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
    }

    fn add_include_chain(mock_resolver: &MockResolver, root_domain: &str, includes: usize) {
        let mut current = root_domain.to_string();

        for index in 1..=includes {
            let next = format!("_spf{index}.example.com");
            mock_resolver.add_record(&current, &format!("v=spf1 include:{next} ~all"));
            current = next;
        }

        mock_resolver.add_record(&current, "v=spf1 ip4:192.0.2.10");
    }

    #[tokio::test]
    async fn test_lookup_limit_allows_ten_includes() {
        let mock_resolver = resolver_with_target();
        add_include_chain(&mock_resolver, "example.com", DNS_LOOKUP_LIMIT);

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
        assert_eq!(result.visited, DNS_LOOKUP_LIMIT + 2);
    }

    #[tokio::test]
    async fn test_lookup_limit_exceeded_is_permerror() {
        let mock_resolver = resolver_with_target();
        add_include_chain(&mock_resolver, "example.com", DNS_LOOKUP_LIMIT + 1);

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::PermError);
        assert_eq!(
            result.error.map(|error| error.kind),
            Some(ErrorKind::LookupLimitExceeded)
        );
        assert_eq!(result.visited, DNS_LOOKUP_LIMIT + 2);
    }

    #[tokio::test]
    async fn test_unevaluated_mechanisms_count_towards_the_lookup_limit() {
        let mock_resolver = resolver_with_target();
        mock_resolver.add_record(
            "example.com",
            &format!(
                "v=spf1 {}include:target.com -all",
                "a ".repeat(DNS_LOOKUP_LIMIT)
            ),
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::PermError);
    }

    #[tokio::test]
    async fn test_lookup_limit_is_not_reached_by_a_match_before_it() {
        let mock_resolver = resolver_with_target();
        add_include_chain(&mock_resolver, "_chain.example.com", DNS_LOOKUP_LIMIT + 1);
        mock_resolver.add_record(
            "example.com",
            "v=spf1 ip4:192.0.2.10 include:_chain.example.com ~all",
        );

        let result = check(&mock_resolver, "example.com", "target.com").await;

        assert_eq!(result.result, SpfResult::Pass);
    }
}
