use url::{Host, Url};

/// Where the credentials of an item may be filled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlRule {
    ExactHost,
    /// All hosts under the same registrable domain.
    Domain,
}

fn parse(text: &str) -> Option<Url> {
    let url = if text.contains("://") {
        Url::parse(text)
    } else {
        Url::parse(&format!("https://{text}"))
    };
    url.ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
}

fn registrable_domain<'a>(host: &'a Host<&'a str>) -> Option<&'a str> {
    match host {
        Host::Domain(name) => psl::domain_str(name),
        // Addresses have no subdomains.
        Host::Ipv4(_) | Host::Ipv6(_) => None,
    }
}

/// Whether credentials saved for `saved` may be filled in at `target`. Both can
/// be URLs or host names. Host names count as HTTPS.
pub fn url_matches(saved: &str, rule: UrlRule, target: &str) -> bool {
    let (Some(saved), Some(target)) = (parse(saved), parse(target)) else {
        return false;
    };
    // Anyone on the network could read them.
    if saved.scheme() == "https" && target.scheme() == "http" {
        return false;
    }
    let (Some(saved), Some(target)) = (saved.host(), target.host()) else {
        return false;
    };
    match rule {
        _ if saved == target => true,
        UrlRule::ExactHost => false,
        UrlRule::Domain => match (registrable_domain(&saved), registrable_domain(&target)) {
            (Some(saved), Some(target)) => saved == target,
            _ => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_hosts() {
        let matches = |saved, target| url_matches(saved, UrlRule::ExactHost, target);
        assert!(matches(
            "https://example.org/login",
            "https://example.org/a?b"
        ));
        assert!(matches("Example.org", "example.org"));
        assert!(matches("https://bücher.example", "xn--bcher-kva.example"));
        assert!(!matches("https://example.org", "https://login.example.org"));
        assert!(!matches(
            "https://example.org",
            "https://example.org.evil.com"
        ));
        assert!(!matches(
            "https://example.org",
            "https://example.org@evil.com"
        ));
        assert!(!matches("", ""));
    }

    #[test]
    fn whole_domains_end_at_public_suffixes() {
        let matches = |saved, target| url_matches(saved, UrlRule::Domain, target);
        assert!(matches("https://www.example.co.uk", "login.example.co.uk"));
        assert!(!matches("https://example.co.uk", "other.co.uk"));
        assert!(!matches("https://ada.github.io", "https://eve.github.io"));
        assert!(!matches("https://10.0.0.1", "https://10.0.0.2"));
        assert!(matches("http://10.0.0.1", "http://10.0.0.1:8080"));
    }

    #[test]
    fn https_credentials_are_not_filled_into_http_pages() {
        let matches = |saved, target| url_matches(saved, UrlRule::Domain, target);
        assert!(!matches("https://example.org", "http://example.org"));
        assert!(!matches("example.org", "http://example.org"));
        assert!(matches("http://example.org", "https://example.org"));
        assert!(!matches("https://example.org", "ftp://example.org"));
    }
}
