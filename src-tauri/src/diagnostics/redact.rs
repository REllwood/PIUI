use regex::Regex;

pub fn redact_text(value: &str) -> String {
    let credential = Regex::new(
        r"(?i)(authorization|api[_-]?key|cookie|set-cookie|token|secret|password|client[_-]?secret)\s*[:=]\s*[^,;\r\n]*",
    )
    .expect("static credential redaction pattern");
    let bearer =
        Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+").expect("static bearer redaction pattern");
    let home = Regex::new(r"/Users/[^/\s]+/?").expect("static home redaction pattern");
    let query = Regex::new(r"(?i)([?&](?:code|state|token|key)=)[^&\s]+")
        .expect("static query redaction pattern");
    let user_info =
        Regex::new(r"://[^/\s:@]+:[^/\s@]+@").expect("static URL user-info redaction pattern");
    let result = user_info.replace_all(value, "://[redacted]@");
    let result = credential.replace_all(&result, "$1=[redacted]");
    let result = bearer.replace_all(&result, "Bearer [redacted]");
    let result = home.replace_all(&result, "/Users/[home]/");
    query
        .replace_all(&result, "$1[redacted]")
        .chars()
        .take(131_072)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::redact_text;

    #[test]
    fn text_redaction_removes_headers_queries_and_home_paths() {
        let canaries = [
            "PIUI_AUTH_CANARY",
            "PIUI_COOKIE_CANARY",
            "PIUI_QUERY_CANARY",
            "piuicanaryuser",
            "PIUI_USERINFO_CANARY",
        ];
        let output = redact_text(
            "Authorization: Bearer PIUI_AUTH_CANARY; Cookie=session=PIUI_COOKIE_CANARY; callback=https://example.test/?code=PIUI_QUERY_CANARY /Users/piuicanaryuser/Documents/project https://deploy:PIUI_USERINFO_CANARY@example.test/",
        );
        for canary in canaries {
            assert!(!output.contains(canary), "redaction leaked {canary}");
        }
        assert!(output.contains("[redacted]"));
        assert!(output.contains("/Users/[home]/"));
    }
}
