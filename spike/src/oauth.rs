//! OAuth 2.0 device authorization grant (RFC 8628).
//!
//! The official client uses it for the interactive login: the user opens
//! a URL and enters a code, and the client receives a JWT that it sends
//! to the management server instead of a setup key.

use std::io::{Read, Write};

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

/// POSTs a form-encoded body to an HTTPS URL and returns the response body.
pub fn http_post(url: &str, body: &str) -> Result<String, String> {
    let url = url.strip_prefix("https://").ok_or("not https")?;
    let (host, path) = match url.find('/') {
        Some(i) => (&url[..i], &url[i..]),
        None => (url, "/"),
    };
    let mut stream = crate::tls::TlsStream::connect(host, 443, "")
        .map_err(|e| format!("tls connect: {}", e))?;
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path, host, body.len(), body
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf).to_string();
    // Extract the body (after the blank line).
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok(body)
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
    let device_code = json_str(&resp, "device_code").ok_or("no device_code")?;
    let user_code = json_str(&resp, "user_code").ok_or("no user_code")?;
    let verification_uri_complete = json_str(&resp, "verification_uri_complete");
    let verification_uri = json_str(&resp, "verification_uri")
        .ok_or("no verification_uri")?;
    let url = verification_uri_complete.clone().unwrap_or_else(|| {
        format!("{}?user_code={}", verification_uri, user_code)
    });
    let interval: u64 = json_str(&resp, "interval")
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    eprintln!("Open this URL in a browser: {}", verification_uri);
    eprintln!("And enter this code: {}", user_code);
    if let Some(complete) = verification_uri_complete {
        eprintln!("Or open this link directly: {}", complete);
    }

    // Poll the token endpoint.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(interval));
        let body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={}&client_id={}",
            url_encode(&device_code),
            url_encode(&cfg.client_id)
        );
        let resp = http_post(&cfg.token_endpoint, &body)?;
        if let Some(token) = json_str(&resp, "access_token") {
            return Ok(token);
        }
        if let Some(err) = json_str(&resp, "error") {
            if err == "authorization_pending" || err == "slow_down" {
                continue;
            }
            return Err(format!("oauth error: {}", err));
        }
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
