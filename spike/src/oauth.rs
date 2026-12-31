//! OAuth 2.0 device authorization grant (RFC 8628).
//!
//! The official client uses it for the interactive login: the user opens
//! a URL and enters a code, and the client receives a JWT that it sends
//! to the management server instead of a setup key.

use std::io::Write;
use std::time::Duration;

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Extracts a string value from a simple JSON object.
///
/// The JSON of the endpoints is a flat object with string and number
/// values, so a search for `"key": "value"` (or `"key": value`) is
/// enough. This avoids bringing a JSON parser.
pub fn json_str(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = body.find(&needle)?;
    let rest = &body[idx + needle.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    if rest.starts_with('"') {
        let rest = &rest[1..];
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    } else {
        // Number or boolean.
        let end = rest
            .find(|c: char| c == ',' || c == '}' || c == ' ')
            .unwrap_or(rest.len());
        Some(rest[..end].to_string())
    }
}

/// The status and body of an HTTP response.
struct HttpResponse {
    status: u16,
    body: String,
}

/// Splits an HTTPS URL into host, port, path and Host header.
fn parse_https_url(url: &str) -> Result<(String, u16, String, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("oauth: URL is not https: {}", url))?;
    let end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    let suffix = &rest[end..];
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let close = after
            .find(']')
            .ok_or_else(|| format!("oauth: malformed IPv6 URL {}", url))?;
        let host = &after[..close];
        let tail = &after[close + 1..];
        let port = if tail.is_empty() {
            443
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("oauth: bad port in {}", url))?
        } else {
            return Err(format!("oauth: malformed IPv6 URL {}", url));
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!("oauth: malformed IPv6 URL {}", url));
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("oauth: bad port in {}", url))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err(format!("oauth: the URL {} has no host", url));
    }
    let path = if suffix.is_empty() || suffix.starts_with('#') {
        "/".to_string()
    } else if suffix.starts_with('/') {
        let path = suffix.split('#').next().unwrap_or(suffix);
        path.to_string()
    } else if suffix.starts_with('?') {
        let path = suffix.split('#').next().unwrap_or(suffix);
        format!("/{}", path)
    } else {
        "/".to_string()
    };
    let host_header = if host.contains(':') {
        if port == 443 {
            format!("[{}]", host)
        } else {
            format!("[{}]:{}", host, port)
        }
    } else if port == 443 {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };
    Ok((host, port, path, host_header))
}

fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("oauth: malformed chunked response")?;
        let line = std::str::from_utf8(&body[..line_end])
            .map_err(|_| "oauth: malformed chunk header")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "oauth: malformed chunk size")?;
        body = &body[line_end + 2..];
        if size == 0 {
            break;
        }
        if body.get(size..size.saturating_add(2)) != Some(b"\r\n".as_slice()) {
            return Err("oauth: truncated chunked response".into());
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
    Ok(out)
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("oauth: malformed HTTP response")?;
    let headers = String::from_utf8_lossy(&raw[..split]);
    let mut lines = headers.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("oauth: missing HTTP status")?
        .parse()
        .map_err(|_| "oauth: malformed HTTP status")?;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let body_raw = &raw[split + 4..];
    let body = if chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok(HttpResponse {
        status,
        body: String::from_utf8_lossy(&body).to_string(),
    })
}

fn error_detail(resp: &HttpResponse) -> String {
    let error = json_str(&resp.body, "error");
    let description = json_str(&resp.body, "error_description");
    let detail = match (error, description) {
        (Some(e), Some(d)) if !d.is_empty() => format!("{}: {}", e, d),
        (Some(e), _) => e,
        (None, Some(d)) if !d.is_empty() => d,
        _ => resp.body.trim().chars().take(200).collect(),
    };
    if detail.is_empty() {
        format!("oauth error (http {})", resp.status)
    } else {
        format!("oauth error (http {}): {}", resp.status, detail)
    }
}

/// POSTs a form-encoded body to an HTTPS URL and reads the response.
fn http_post(url: &str, body: &str) -> Result<HttpResponse, String> {
    let (host, port, path, host_header) = parse_https_url(url)?;
    let mut stream = crate::tls::TlsStream::connect(&host, port, "")
        .map_err(|e| format!("tls connect: {}", e))?;
    stream
        .set_read_timeout(Some(HTTP_TIMEOUT))
        .map_err(|e| format!("oauth timeout: {}", e))?;
    stream
        .set_write_timeout(Some(HTTP_TIMEOUT))
        .map_err(|e| format!("oauth timeout: {}", e))?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path, host_header, body.len(), body
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let buf = crate::tls::read_answer(stream).map_err(|e| e.to_string())?;
    parse_http_response(&buf)
}

/// Runs the device authorization flow and returns a JWT.
///
/// The flow: get the provider config from the management server, request
/// a device code from the IDP, show the URL and code to the user, poll
/// the token endpoint until the user authorizes, and return the JWT.
pub fn device_flow(mgmt: &mut crate::mgmt::MgmtClient) -> Result<String, String> {
    let flow = mgmt.device_authorization_flow()?;
    let cfg = flow.provider_config.ok_or("no provider config")?;
    if cfg.device_auth_endpoint.is_empty() {
        return Err("no device auth endpoint".to_string());
    }
    // Request a device code.
    let body = format!(
        "client_id={}&scope={}",
        url_encode(&cfg.client_id),
        url_encode(&cfg.scope)
    );
    let resp = http_post(&cfg.device_auth_endpoint, &body)?;
    if !(200..300).contains(&resp.status) {
        return Err(error_detail(&resp));
    }
    let device_code = json_str(&resp.body, "device_code").ok_or("no device_code")?;
    let user_code = json_str(&resp.body, "user_code").ok_or("no user_code")?;
    let verification_uri_complete = json_str(&resp.body, "verification_uri_complete");
    let verification_uri = json_str(&resp.body, "verification_uri")
        .ok_or("no verification_uri")?;
    let mut interval: u64 = json_str(&resp.body, "interval")
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    eprintln!("Open this URL in a browser: {}", verification_uri);
    eprintln!("And enter this code: {}", user_code);
    if let Some(complete) = verification_uri_complete {
        eprintln!("Or open this link directly: {}", complete);
    }

    // Poll the token endpoint.
    loop {
        std::thread::sleep(Duration::from_secs(interval));
        let body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={}&client_id={}",
            url_encode(&device_code),
            url_encode(&cfg.client_id)
        );
        let resp = http_post(&cfg.token_endpoint, &body)?;
        if let Some(err) = json_str(&resp.body, "error") {
            if err == "authorization_pending" {
                continue;
            }
            if err == "slow_down" {
                interval = interval.saturating_add(5);
                continue;
            }
            return Err(error_detail(&resp));
        }
        if !(200..300).contains(&resp.status) {
            return Err(error_detail(&resp));
        }
        if let Some(token) = json_str(&resp.body, "access_token") {
            return Ok(token);
        }
        return Err("oauth: the token response has no access_token".to_string());
    }
}

fn url_encode(s: &str) -> String {
    // Minimal percent-encoding for form values.
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push_str(&format!("{:02x}", b));
            }
        }
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_parses_host_port_and_path() {
        let (host, port, path, header) = parse_https_url("https://idp.example/oauth/device?x=1").unwrap();
        assert_eq!(host, "idp.example");
        assert_eq!(port, 443);
        assert_eq!(path, "/oauth/device?x=1");
        assert_eq!(header, "idp.example");

        let (_, port, path, header) = parse_https_url("https://idp.example:8443").unwrap();
        assert_eq!(port, 8443);
        assert_eq!(path, "/");
        assert_eq!(header, "idp.example:8443");
    }

    #[test]
    fn https_url_parses_ipv6() {
        let (host, port, path, header) = parse_https_url("https://[2001:db8::1]/token").unwrap();
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 443);
        assert_eq!(path, "/token");
        assert_eq!(header, "[2001:db8::1]");
        assert!(parse_https_url("http://idp.example").is_err());
        assert!(parse_https_url("https://2001:db8::1").is_err());
    }

    #[test]
    fn http_response_parses_plain_and_chunked_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let resp = parse_http_response(plain).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "hello");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(chunked).unwrap();
        assert_eq!(resp.body, "hello world");
    }

    #[test]
    fn oauth_error_keeps_error_description() {
        let raw = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 72\r\n\r\n{\"error\":\"invalid_grant\",\"error_description\":\"the code expired\"}";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 400);
        let msg = error_detail(&resp);
        assert!(msg.contains("invalid_grant"));
        assert!(msg.contains("the code expired"));
    }

    #[test]
    fn http_error_helpers_validate_input() {
        assert!(parse_http_response(b"not http").is_err());
        assert!(decode_chunked(b"5\r\nhello").is_err());
        assert!(decode_chunked(b"ffffffffffffffff\r\nhello").is_err());
    }
}
