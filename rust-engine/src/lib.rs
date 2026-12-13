use serde::Serialize;
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
pub struct Finding {
    pub title: &'static str,
    pub explanation: &'static str,
    pub severity: &'static str,
}

#[derive(Serialize)]
pub struct LocalVerdict {
    pub severity: &'static str,
    pub risk_score: u8,
    pub findings: Vec<Finding>,
}

const RISKY_TLDS: &[&str] = &[
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan", "work", "zip", "mov", "buzz",
    "cam", "icu",
];

const BRAND_RULES: &[(&str, &[&str])] = &[
    ("paypal", &["paypal.com", "paypal.me"]),
    (
        "microsoft",
        &[
            "microsoft.com",
            "microsoftonline.com",
            "live.com",
            "office.com",
            "outlook.com",
            "github.com",
        ],
    ),
    ("google", &["google.com", "gmail.com", "youtube.com"]),
    ("apple", &["apple.com", "icloud.com"]),
    ("amazon", &["amazon.com"]),
    ("binance", &["binance.com"]),
    ("metamask", &["metamask.io"]),
];

fn deobfuscate(input: &str) -> String {
    input
        .to_ascii_lowercase()
        .replace("rn", "m")
        .replace("vv", "w")
        .replace('0', "o")
        .replace('1', "l")
        .replace('3', "e")
        .replace('4', "a")
        .replace('5', "s")
        .replace('7', "t")
}

fn is_official(host: &str, domains: &[&str]) -> bool {
    domains
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

fn score_to_severity(score: u8) -> &'static str {
    if score >= 65 {
        "threat"
    } else if score >= 30 {
        "suspicious"
    } else {
        "safe"
    }
}

pub fn analyze_url_core(raw_url: &str) -> LocalVerdict {
    let lower = raw_url.trim().to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or("");

    let mut score: u16 = 0;
    let mut findings = Vec::new();

    if authority.contains('@') {
        score += 75;
        findings.push(Finding {
            title: "Credential-style '@' URL deception",
            explanation: "URL contains '@' in the authority segment to mask the true host.",
            severity: "threat",
        });
    }

    if host.contains("xn--") {
        score += 45;
        findings.push(Finding {
            title: "Punycode / IDN lookalike risk",
            explanation: "Punycode hostnames can disguise non-ASCII characters as trusted brands.",
            severity: "suspicious",
        });
    }

    let deob = deobfuscate(host);
    for (brand, official) in BRAND_RULES {
        if !is_official(host, official) && deob.contains(brand) {
            score += 65;
            findings.push(Finding {
                title: "Possible brand impersonation",
                explanation: "Hostname mimics a well-known brand outside its official domains.",
                severity: "threat",
            });
            break;
        }
    }

    if let Some(tld) = host.rsplit('.').next() {
        if RISKY_TLDS.contains(&tld) {
            score += 30;
            findings.push(Finding {
                title: "High-risk top-level domain",
                explanation: "The domain uses a TLD frequently abused in phishing campaigns.",
                severity: "suspicious",
            });
        }
    }

    let bounded = score.min(100) as u8;
    LocalVerdict {
        severity: score_to_severity(bounded),
        risk_score: bounded,
        findings,
    }
}

#[wasm_bindgen]
pub fn analyze_url_json(raw_url: &str) -> String {
    let verdict = analyze_url_core(raw_url);
    serde_json::to_string(&verdict).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_paypal_typosquat() {
        let res = analyze_url_core("https://paypa1-verify.xyz/login");
        assert_eq!(res.severity, "threat");
        assert!(res.risk_score >= 65);
    }

    #[test]
    fn allows_official_microsoft() {
        let res = analyze_url_core("https://outlook.live.com/mail");
        assert_eq!(res.severity, "safe");
    }
}
