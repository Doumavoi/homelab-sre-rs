/// Redact sensitive tokens, webhooks, and passwords before sending any text to the LLM or Discord.
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();

    while i < bytes.len() {
        let rest = &input[i..];

        // 1. Discord webhooks
        if let Some(len) = match_prefix_ci(rest, "https://discord.com/api/webhooks/")
            .or_else(|| match_prefix_ci(rest, "https://discordapp.com/api/webhooks/"))
        {
            let end = scan_token_end(&rest[len..]);
            out.push_str("[DISCORD_WEBHOOK_REDACTED]");
            i += len + end;
            continue;
        }

        // 2. GitHub PATs / OpenAI / Anthropic keys
        if rest.starts_with("ghp_")
            || rest.starts_with("gho_")
            || rest.starts_with("ghu_")
            || rest.starts_with("ghs_")
            || rest.starts_with("github_pat_")
            || rest.starts_with("sk-")
        {
            let end = scan_token_end(rest);
            if end >= 16 {
                out.push_str("[API_TOKEN_REDACTED]");
                i += end;
                continue;
            }
        }

        // 3. Bearer <token>
        if let Some(len) = match_prefix_ci(rest, "bearer ") {
            let after = &rest[len..];
            let end = scan_token_end(after);
            if end >= 12 {
                out.push_str("Bearer [TOKEN_REDACTED]");
                i += len + end;
                continue;
            }
        }

        // 4. Key=value or Key: value for password/secret/token/api_key
        if let Some((prefix_len, val_len)) = match_secret_kv(rest) {
            out.push_str(&rest[..prefix_len]);
            out.push_str("[REDACTED]");
            i += prefix_len + val_len;
            continue;
        }

        // Advance one UTF-8 char
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn match_prefix_ci(s: &str, prefix: &str) -> Option<usize> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(prefix.len())
    } else {
        None
    }
}

fn scan_token_end(s: &str) -> usize {
    s.bytes()
        .take_while(|&b| {
            !matches!(
                b,
                b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}'
            )
        })
        .count()
}

fn match_secret_kv(rest: &str) -> Option<(usize, usize)> {
    const KEYS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "token",
        "x-api-key",
    ];
    for key in KEYS {
        let Some(klen) = match_prefix_ci(rest, key) else {
            continue;
        };
        let after_key = &rest[klen..];
        let mut sep = 0usize;
        for b in after_key.bytes() {
            if matches!(b, b' ' | b'\t' | b'"' | b'\'') {
                sep += 1;
            } else {
                break;
            }
        }
        let after_sp = &after_key[sep..];
        if !(after_sp.starts_with('=') || after_sp.starts_with(':')) {
            continue;
        }
        sep += 1;
        for b in after_key[sep..].bytes() {
            if matches!(b, b' ' | b'\t' | b'"' | b'\'') {
                sep += 1;
            } else {
                break;
            }
        }
        let val_slice = &after_key[sep..];
        let val_len = scan_token_end(val_slice);
        if val_len >= 6 && !val_slice.starts_with("[REDACTED]") {
            return Some((klen + sep, val_len));
        }
    }
    None
}

pub fn truncate_tail(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    format!("...[truncated]\n{}", &s[start..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_webhooks_and_passwords() {
        let sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456\n\
                      webhook=https://discord.com/api/webhooks/12345/secret-token-abc\n\
                      pat=ghp_1234567890abcdefghijklmnop\n\
                      password=supersecret123 normal=ok";
        let out = redact_secrets(sample);
        assert!(!out.contains("eyJhbGci"));
        assert!(!out.contains("secret-token-abc"));
        assert!(!out.contains("ghp_12345"));
        assert!(!out.contains("supersecret123"));
        assert!(out.contains("normal=ok"));
    }
}
