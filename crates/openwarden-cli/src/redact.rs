//! What `--redact` leaves of a login URI. URIs are free text, and a link can
//! carry a token anywhere past its host, so only a web address's origin is
//! printed.

use openwarden::{ExposeSecret as _, SecretString};
use url::{Host, Url};

/// The part of a login URI that `--redact` prints, or `None` to withhold it.
///
/// An `http` or `https` URL keeps its scheme, host and port (a scheme's
/// default port is left out). Userinfo, path, query and fragment are
/// dropped. Anything else is withheld: other schemes, a host without a
/// scheme, a regular expression, text that isn't a URL, and a URL whose
/// userinfo may hold an unescaped `/`, `?` or `#`.
pub fn uri(stored: &SecretString) -> Option<SecretString> {
    let text = stored.expose_secret().trim();
    // The parser is lenient: it reads `\` as `/`, skips tabs and newlines,
    // and takes `https:word` and `https:///word` for `https://word`. None of
    // those is plainly a web address, so its "host" could be anything.
    if text.contains(|letter: char| letter == '\\' || letter.is_ascii_control()) {
        return None;
    }
    let (scheme, rest) = text.split_once("://")?;
    let web = ["http", "https"]
        .iter()
        .any(|name| scheme.eq_ignore_ascii_case(name));
    if !web || rest.starts_with('/') {
        return None;
    }
    // Userinfo ends at an `@`, but the parser ends the host at the first of
    // these. With a `:` before it and an `@` after it, the "host and port"
    // may be a username and the start of a password.
    if let Some((authority, tail)) = rest.split_once(['/', '?', '#'])
        && authority.contains(':')
        && tail.contains('@')
    {
        return None;
    }
    let url = Url::parse(text).ok()?;
    match url.host()? {
        // The parser lets regex characters such as `*` and `(` through.
        Host::Domain(name) if !is_domain(name) => None,
        _ => Some(SecretString::from(url.origin().ascii_serialization())),
    }
}

/// Only characters of a DNS name (the parser has already encoded an
/// international one as punycode).
fn is_domain(name: &str) -> bool {
    name.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris() {
        for (stored, printed) in [
            // Web URLs: the scheme, host and port.
            ("https://example.com", Some("https://example.com")),
            ("HTTP://Example.com/", Some("http://example.com")),
            ("http://localhost:8080", Some("http://localhost:8080")),
            ("https://192.0.2.1:8443/a", Some("https://192.0.2.1:8443")),
            (
                "https://[2001:db8::1]:8443/",
                Some("https://[2001:db8::1]:8443"),
            ),
            ("https://example.com:443/", Some("https://example.com")),
            (
                "https://bücher.example/",
                Some("https://xn--bcher-kva.example"),
            ),
            (
                "https://user:pass@example.com:8443/a/b?token=x#y",
                Some("https://example.com:8443"),
            ),
            ("https://user@example.com/", Some("https://example.com")),
            ("https://:pass@example.com/", Some("https://example.com")),
            ("https://a@b:pass@example.com/", Some("https://example.com")),
            ("https://example.com?token=x", Some("https://example.com")),
            ("https://example.com#token", Some("https://example.com")),
            (
                "https://example.com/reset/token",
                Some("https://example.com"),
            ),
            (" https://example.com/?x ", Some("https://example.com")),
            ("https://example.com/@name", Some("https://example.com")),
            (
                "https://example.com/?mail=a@example.org",
                Some("https://example.com"),
            ),
            // Userinfo with an unescaped delimiter, or a port and a later
            // `@`, which looks the same.
            ("https://alice:1234/x@example.com", None),
            ("https://alice:1234?x@example.com", None),
            ("https://alice:1234#x@example.com", None),
            ("https://alice:/x@example.com", None),
            ("https://example.com:8443/@name", None),
            // Other schemes.
            ("androidapp://com.example.app", None),
            ("iosapp://com.example.app", None),
            ("otpauth://totp/Example:alice?secret=JBSWY3DP", None),
            ("otpauth:JBSWY3DP", None),
            ("data:text/plain,secret", None),
            ("javascript:alert(1)", None),
            ("javascript://example.com/%0Aalert(1)", None),
            ("mailto:alice@example.com", None),
            ("ftp://user:pass@example.com/", None),
            ("ssh://example.com", None),
            ("file:///home/alice/secret", None),
            ("blob:https://example.com/secret", None),
            ("view-source:https://example.com/secret", None),
            // No scheme.
            ("example.com", None),
            ("example.com:8443/a?token=x#y", None),
            ("//example.com/a", None),
            ("user:pass@example.com", None),
            ("localhost:8080", None),
            ("192.0.2.1", None),
            // Not URLs, or only to a lenient parser.
            ("", None),
            ("hunter2", None),
            ("correct horse battery staple", None),
            ("https:hunter2", None),
            ("https:/hunter2", None),
            ("https:///hunter2", None),
            ("https://\t/hunter2", None),
            ("https:\\\\hunter2", None),
            ("https:hunter2://example.com", None),
            ("https://", None),
            ("https://exa mple.com/secret", None),
            ("https://user:pa/ss@example.com/", None),
            ("https://example.com:99999/", None),
            // Regexes.
            (r"^https://.*\.example\.com/.*$", None),
            (r"https://example\.com/.*", None),
            ("https://.*.example.com/", None),
            ("https://(www.)?example.com/", None),
            ("https://(www|app).example.com/", None),
            ("https://[a-z]+.example.com/", None),
            ("^example.com$", None),
            (".*", None),
            // A regex whose host is a plain name is a web address.
            ("https://example.com/(a|b)", Some("https://example.com")),
        ] {
            let out = uri(&SecretString::from(stored));
            assert_eq!(
                out.as_ref().map(SecretString::expose_secret),
                printed,
                "{stored}"
            );
        }
    }
}
