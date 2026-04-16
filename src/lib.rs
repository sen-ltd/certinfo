//! certinfo — TLS certificate inspection library.
//!
//! The public surface is intentionally small: [`fetch`] connects to a host,
//! performs a TLS handshake (without verifying the chain, so expired and
//! self-signed certs can be inspected), and returns a [`CertReport`].
//! Rendering is delegated to [`render_human`] and [`render_json`].

use std::fmt;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use serde::Serialize;
use ::time::OffsetDateTime;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Everything a caller needs to format or monitor a certificate chain.
#[derive(Debug, Serialize)]
pub struct CertReport {
    pub host: String,
    pub port: u16,
    pub leaf: CertDetails,
    pub chain: Vec<CertDetails>,
    pub fetched_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertDetails {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub sans: Vec<String>,
    pub signature_algorithm: String,
    pub is_ca: bool,
    pub self_signed: bool,
}

#[derive(Debug)]
pub enum Error {
    InvalidHost(String),
    Connect(String),
    Handshake(String),
    NoCerts,
    Parse(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidHost(h) => write!(f, "invalid hostname: {h}"),
            Error::Connect(m) => write!(f, "connect: {m}"),
            Error::Handshake(m) => write!(f, "tls handshake: {m}"),
            Error::NoCerts => write!(f, "server presented no certificates"),
            Error::Parse(m) => write!(f, "x509 parse: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Connect to `host:port`, complete the TLS handshake, and return parsed
/// details for every certificate the server presents.
pub fn fetch(host: &str, port: u16, timeout_secs: u64) -> Result<CertReport, Error> {
    let chain = fetch_chain(host, port, timeout_secs)?;
    let details: Vec<CertDetails> = chain
        .iter()
        .map(|der| parse_cert(der))
        .collect::<Result<Vec<_>, _>>()?;
    let leaf = details.first().cloned().ok_or(Error::NoCerts)?;
    Ok(CertReport {
        host: host.to_string(),
        port,
        leaf,
        chain: details,
        fetched_at: OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "unknown".into()),
    })
}

fn fetch_chain(host: &str, port: u16, timeout_secs: u64) -> Result<Vec<Vec<u8>>, Error> {
    // Install ring as the default crypto provider on first call. Safe to call
    // more than once — rustls ignores duplicates.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| Error::InvalidHost(host.to_string()))?;
    let mut conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| Error::Handshake(e.to_string()))?;

    let mut sock = TcpStream::connect((host, port))
        .map_err(|e| Error::Connect(format!("{host}:{port}: {e}")))?;
    let to = Duration::from_secs(timeout_secs);
    sock.set_read_timeout(Some(to)).ok();
    sock.set_write_timeout(Some(to)).ok();

    while conn.is_handshaking() {
        let (rd, wr) = conn
            .complete_io(&mut sock)
            .map_err(|e| Error::Handshake(e.to_string()))?;
        if rd == 0 && wr == 0 {
            break;
        }
    }

    let owned: Vec<Vec<u8>> = {
        let certs = conn.peer_certificates().ok_or(Error::NoCerts)?;
        if certs.is_empty() {
            return Err(Error::NoCerts);
        }
        certs.iter().map(|c| c.as_ref().to_vec()).collect()
    };

    // Politely close. We ignore errors — the cert is already in hand.
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(owned)
}

#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end: &CertificateDer<'_>,
        _inter: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

pub fn parse_cert(der: &[u8]) -> Result<CertDetails, Error> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| Error::Parse(e.to_string()))?;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let serial_hex = format_serial(cert.raw_serial());

    let not_before = cert.validity().not_before.to_datetime();
    let not_after = cert.validity().not_after.to_datetime();
    let days_remaining = days_until(not_after, OffsetDateTime::now_utc());

    let sans = extract_sans(&cert);
    let signature_algorithm = algorithm_name(&cert.signature_algorithm.algorithm);
    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|bc| bc.value.ca)
        .unwrap_or(false);
    let self_signed = subject == issuer;

    Ok(CertDetails {
        subject,
        issuer,
        serial_hex,
        not_before: format_rfc3339(not_before),
        not_after: format_rfc3339(not_after),
        days_remaining,
        sans,
        signature_algorithm,
        is_ca,
        self_signed,
    })
}

fn format_serial(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| dt.to_string())
}

/// Return the whole-day difference between `future` and `now`, rounded toward
/// zero. Exposed for tests.
pub fn days_until(future: OffsetDateTime, now: OffsetDateTime) -> i64 {
    (future - now).whole_days()
}

fn extract_sans(cert: &X509Certificate) -> Vec<String> {
    let Ok(Some(ext)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    ext.value
        .general_names
        .iter()
        .map(render_general_name)
        .collect()
}

fn render_general_name(gn: &GeneralName) -> String {
    match gn {
        GeneralName::DNSName(s) => format!("DNS:{s}"),
        GeneralName::IPAddress(bytes) => format!("IP:{}", render_ip(bytes)),
        GeneralName::URI(s) => format!("URI:{s}"),
        GeneralName::RFC822Name(s) => format!("email:{s}"),
        other => format!("{other:?}"),
    }
}

fn render_ip(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]),
        16 => {
            let mut parts = Vec::with_capacity(8);
            for i in 0..8 {
                let hi = bytes[i * 2] as u16;
                let lo = bytes[i * 2 + 1] as u16;
                parts.push(format!("{:x}", (hi << 8) | lo));
            }
            parts.join(":")
        }
        _ => format!("{bytes:?}"),
    }
}

fn algorithm_name(oid: &x509_parser::oid_registry::Oid) -> String {
    // A pragmatic subset. The wider world of OIDs is huge; we cover what
    // ~99% of TLS certificates use today.
    let raw = oid.to_id_string();
    match raw.as_str() {
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".into(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".into(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".into(),
        "1.2.840.113549.1.1.10" => "rsassaPss".into(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".into(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".into(),
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512".into(),
        "1.3.101.112" => "Ed25519".into(),
        _ => raw,
    }
}

// ---------- rendering ----------

pub struct RenderOptions {
    pub color: bool,
    pub show_chain: bool,
    pub threshold_days: Option<i64>,
}

pub fn render_human(report: &CertReport, opts: &RenderOptions) -> String {
    let mut out = String::new();
    out.push_str(&header(report, opts));
    out.push_str(&details_block(&report.leaf, opts, true));
    if opts.show_chain && report.chain.len() > 1 {
        for (i, c) in report.chain.iter().enumerate().skip(1) {
            out.push('\n');
            out.push_str(&label(
                &format!("  Chain #{i}  {}", short_name(&c.subject)),
                Style::Dim,
                opts.color,
            ));
            out.push('\n');
            out.push_str(&details_block(c, opts, false));
        }
    }
    out
}

fn header(report: &CertReport, opts: &RenderOptions) -> String {
    let title = format!("{}:{}", report.host, report.port);
    format!(
        "{}\n{}\n",
        label(&title, Style::Bold, opts.color),
        "─".repeat(title.chars().count().min(60)),
    )
}

fn details_block(c: &CertDetails, opts: &RenderOptions, is_leaf: bool) -> String {
    let mut lines = Vec::new();
    lines.push(kv("Subject    ", &short_name(&c.subject), opts));
    lines.push(kv("Issuer     ", &short_name(&c.issuer), opts));
    lines.push(kv("Serial     ", &c.serial_hex, opts));
    lines.push(kv("Not before ", &c.not_before, opts));
    lines.push(format!(
        "  {}: {}  {}",
        label("Not after  ", Style::Key, opts.color),
        c.not_after,
        days_badge(c.days_remaining, opts),
    ));
    lines.push(kv("Signature  ", &c.signature_algorithm, opts));
    if is_leaf {
        let sans = if c.sans.is_empty() {
            "(none)".into()
        } else {
            c.sans.join(", ")
        };
        lines.push(kv("SAN        ", &sans, opts));
    }
    if c.self_signed {
        lines.push(format!(
            "  {}",
            label("self-signed", Style::Warn, opts.color)
        ));
    }
    if let Some(t) = opts.threshold_days {
        if is_leaf {
            let verdict = if c.days_remaining < 0 {
                ("EXPIRED", Style::Error)
            } else if c.days_remaining < t {
                ("BELOW THRESHOLD", Style::Error)
            } else {
                ("OK", Style::Ok)
            };
            lines.push(format!(
                "  {}: {} (threshold {}d)",
                label("Verdict    ", Style::Key, opts.color),
                label(verdict.0, verdict.1, opts.color),
                t,
            ));
        }
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

fn kv(key: &str, value: &str, opts: &RenderOptions) -> String {
    format!("  {}: {}", label(key, Style::Key, opts.color), value)
}

fn days_badge(days: i64, opts: &RenderOptions) -> String {
    let (text, style) = if days < 0 {
        (format!("EXPIRED {} days ago", -days), Style::Error)
    } else if days < 7 {
        (format!("{days} days left"), Style::Error)
    } else if days < 30 {
        (format!("{days} days left"), Style::Warn)
    } else {
        (format!("{days} days left"), Style::Ok)
    };
    label(&text, style, opts.color)
}

fn short_name(distinguished: &str) -> String {
    // Pull the CN=... component out for readability. Falls back to the full DN.
    for part in distinguished.split(", ") {
        if let Some(cn) = part.strip_prefix("CN=") {
            return cn.to_string();
        }
    }
    distinguished.to_string()
}

#[derive(Copy, Clone)]
enum Style {
    Bold,
    Dim,
    Key,
    Ok,
    Warn,
    Error,
}

fn label(text: &str, style: Style, color: bool) -> String {
    if !color {
        return text.to_string();
    }
    let code: &str = match style {
        Style::Bold => "\x1b[1m",
        Style::Dim => "\x1b[2m",
        Style::Key => "\x1b[36m",
        Style::Ok => "\x1b[32m",
        Style::Warn => "\x1b[33m",
        Style::Error => "\x1b[31m",
    };
    format!("{code}{text}\x1b[0m")
}

pub fn render_json(report: &CertReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|e| format!(r#"{{"error":"{e}"}}"#))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn days_until_is_truncated() {
        let now = datetime!(2026-04-17 00:00:00 UTC);
        let future = datetime!(2026-04-20 12:00:00 UTC);
        assert_eq!(days_until(future, now), 3);
    }

    #[test]
    fn days_until_negative_for_past() {
        let now = datetime!(2026-04-17 00:00:00 UTC);
        let past = datetime!(2026-04-10 00:00:00 UTC);
        assert_eq!(days_until(past, now), -7);
    }

    #[test]
    fn short_name_picks_cn() {
        assert_eq!(short_name("CN=example.com, O=Example"), "example.com");
        assert_eq!(short_name("O=NoCN"), "O=NoCN");
    }

    #[test]
    fn format_serial_lowercase_hex() {
        assert_eq!(format_serial(&[0x0a, 0xff, 0x01]), "0a:ff:01");
    }

    #[test]
    fn render_ipv4() {
        assert_eq!(render_ip(&[192, 168, 1, 1]), "192.168.1.1");
    }

    #[test]
    fn render_ipv6_basic() {
        let bytes = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        assert_eq!(render_ip(&bytes), "2001:db8:0:0:0:0:0:1");
    }

    #[test]
    fn days_badge_colors_off() {
        let opts = RenderOptions {
            color: false,
            show_chain: false,
            threshold_days: None,
        };
        assert_eq!(days_badge(365, &opts), "365 days left");
        assert_eq!(days_badge(10, &opts), "10 days left");
        assert_eq!(days_badge(-1, &opts), "EXPIRED 1 days ago");
    }

    #[test]
    fn render_human_has_all_sections() {
        let report = sample_report(30);
        let out = render_human(
            &report,
            &RenderOptions {
                color: false,
                show_chain: false,
                threshold_days: Some(14),
            },
        );
        assert!(out.contains("example.com:443"));
        assert!(out.contains("Subject"));
        assert!(out.contains("Not after"));
        assert!(out.contains("Verdict"));
        assert!(out.contains("OK"));
    }

    #[test]
    fn render_human_flags_expiring() {
        let report = sample_report(3);
        let out = render_human(
            &report,
            &RenderOptions {
                color: false,
                show_chain: false,
                threshold_days: Some(14),
            },
        );
        assert!(out.contains("BELOW THRESHOLD"));
    }

    #[test]
    fn render_json_is_valid_json() {
        let report = sample_report(90);
        let out = render_json(&report);
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("valid json");
        assert_eq!(parsed["host"], "example.com");
        assert_eq!(parsed["leaf"]["days_remaining"], 90);
    }

    #[test]
    fn algorithm_name_known_and_unknown() {
        use x509_parser::oid_registry::Oid;
        let rsa_sha256 = Oid::from(&[1, 2, 840, 113549, 1, 1, 11]).unwrap();
        assert_eq!(algorithm_name(&rsa_sha256), "sha256WithRSAEncryption");
        let random = Oid::from(&[1, 2, 3, 4, 5]).unwrap();
        assert_eq!(algorithm_name(&random), "1.2.3.4.5");
    }

    fn sample_report(days: i64) -> CertReport {
        CertReport {
            host: "example.com".into(),
            port: 443,
            leaf: CertDetails {
                subject: "CN=example.com".into(),
                issuer: "CN=Example CA".into(),
                serial_hex: "0a:ff".into(),
                not_before: "2026-01-01T00:00:00Z".into(),
                not_after: "2026-12-31T23:59:59Z".into(),
                days_remaining: days,
                sans: vec!["DNS:example.com".into()],
                signature_algorithm: "ecdsa-with-SHA256".into(),
                is_ca: false,
                self_signed: false,
            },
            chain: vec![],
            fetched_at: "2026-04-17T00:00:00Z".into(),
        }
    }
}
