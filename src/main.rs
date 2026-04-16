use std::io::IsTerminal;
use std::process::ExitCode;

use clap::Parser;

use certinfo::{fetch, render_human, render_json, RenderOptions};

#[derive(Parser, Debug)]
#[command(
    name = "certinfo",
    version,
    about = "Inspect a server's TLS certificate — expiry, issuer, SAN, chain."
)]
struct Cli {
    /// Host to connect to. Accepts `example.com`, `example.com:8443` or
    /// `127.0.0.1:4443`. Default port is 443.
    host: String,

    /// Emit machine-readable JSON instead of the coloured text layout.
    #[arg(long)]
    json: bool,

    /// Show every certificate in the chain, not just the leaf.
    #[arg(long)]
    chain: bool,

    /// Fail with exit code 1 when the leaf certificate has fewer than DAYS
    /// remaining. Set to 0 to only fail on already-expired certificates.
    #[arg(long, value_name = "DAYS")]
    threshold: Option<i64>,

    /// TCP + handshake timeout in seconds.
    #[arg(long, default_value_t = 10)]
    timeout: u64,

    /// Disable coloured output (auto-off when stdout is not a TTY).
    #[arg(long)]
    no_color: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let (host, port) = match split_host(&cli.host) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("certinfo: {msg}");
            return ExitCode::from(2);
        }
    };

    let report = match fetch(&host, port, cli.timeout) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("certinfo: {e}");
            return ExitCode::from(2);
        }
    };

    if cli.json {
        println!("{}", render_json(&report));
    } else {
        let color = !cli.no_color && std::io::stdout().is_terminal();
        let opts = RenderOptions {
            color,
            show_chain: cli.chain,
            threshold_days: cli.threshold,
        };
        print!("{}", render_human(&report, &opts));
    }

    let days = report.leaf.days_remaining;
    match cli.threshold {
        Some(t) if days < t => ExitCode::from(1),
        _ if days < 0 => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

fn split_host(spec: &str) -> Result<(String, u16), String> {
    // Handle IPv6 literals like [::1]:443.
    if let Some(rest) = spec.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("unterminated IPv6 literal in {spec:?}"))?;
        let port = match tail {
            "" => 443,
            t if t.starts_with(':') => t[1..]
                .parse()
                .map_err(|_| format!("invalid port in {spec:?}"))?,
            _ => return Err(format!("unexpected characters after ] in {spec:?}")),
        };
        return Ok((addr.to_string(), port));
    }
    match spec.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p
                .parse()
                .map_err(|_| format!("invalid port in {spec:?}"))?;
            Ok((h.to_string(), port))
        }
        None => Ok((spec.to_string(), 443)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_host_defaults_to_443() {
        assert_eq!(split_host("example.com").unwrap(), ("example.com".into(), 443));
    }

    #[test]
    fn split_host_explicit_port() {
        assert_eq!(
            split_host("example.com:8443").unwrap(),
            ("example.com".into(), 8443)
        );
    }

    #[test]
    fn split_host_ipv6_no_port() {
        assert_eq!(split_host("[::1]").unwrap(), ("::1".into(), 443));
    }

    #[test]
    fn split_host_ipv6_with_port() {
        assert_eq!(split_host("[::1]:4443").unwrap(), ("::1".into(), 4443));
    }

    #[test]
    fn split_host_bad_port() {
        assert!(split_host("example.com:abc").is_err());
    }
}
