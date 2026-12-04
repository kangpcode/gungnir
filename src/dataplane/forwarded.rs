//! Client address resolution behind reverse proxies.
//!
//! `X-Forwarded-For` is only believed from peers listed in `trusted_proxies`;
//! everything else is treated as hostile input, so a client cannot choose its
//! own rate-limit key or forge its address in the logs.

use std::net::IpAddr;

use http::HeaderMap;

use crate::config::IpNet;

/// The header used to chain client addresses.
const FORWARDED_FOR: &str = "x-forwarded-for";

/// Resolves the real client IP from the connection peer and `X-Forwarded-For`.
pub fn client_ip(remote: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    if trusted.is_empty() || !is_trusted(remote, trusted) {
        return remote;
    }
    let Some(value) = headers
        .get(FORWARDED_FOR)
        .and_then(|value| value.to_str().ok())
    else {
        return remote;
    };
    // Walk right to left: the rightmost entry is the one our own proxy added,
    // so the first address we do not trust is the client.
    for entry in value.rsplit(',') {
        match parse_entry(entry) {
            Some(ip) if is_trusted(ip, trusted) => continue,
            Some(ip) => return ip,
            None => return remote,
        }
    }
    remote
}

/// Builds the `X-Forwarded-For` value to send upstream.
///
/// For untrusted peers any client-supplied chain is discarded: the only address
/// we can vouch for is the connection peer.
pub fn forwarded_for(headers: &HeaderMap, remote: IpAddr, trusted: &[IpNet]) -> String {
    if is_trusted(remote, trusted) {
        if let Some(existing) = headers
            .get(FORWARDED_FOR)
            .and_then(|value| value.to_str().ok())
        {
            let existing = existing.trim();
            if !existing.is_empty() {
                return format!("{existing}, {remote}");
            }
        }
    }
    remote.to_string()
}

fn is_trusted(ip: IpAddr, trusted: &[IpNet]) -> bool {
    trusted.iter().any(|net| net.contains(ip))
}

/// Parses one `X-Forwarded-For` element: `1.2.3.4`, `1.2.3.4:5678`, `::1`,
/// `[::1]:5678` or a quoted variant.
fn parse_entry(raw: &str) -> Option<IpAddr> {
    let raw = raw.trim();
    let raw = raw
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(raw);
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(rest) = raw.strip_prefix('[') {
        return rest.split(']').next()?.parse().ok();
    }
    let (host, port) = raw.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    host.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(entries: &[&str]) -> Vec<IpNet> {
        entries.iter().filter_map(|raw| IpNet::parse(raw)).collect()
    }

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(FORWARDED_FOR, value.parse().unwrap());
        headers
    }

    #[test]
    fn ignores_forwarded_for_from_untrusted_peers() {
        let remote: IpAddr = "203.0.113.9".parse().unwrap();
        let headers = headers("198.51.100.7");
        assert_eq!(client_ip(remote, &headers, &nets(&["10.0.0.0/8"])), remote);
        assert_eq!(
            forwarded_for(&headers, remote, &nets(&["10.0.0.0/8"])),
            "203.0.113.9"
        );
    }

    #[test]
    fn walks_the_chain_until_an_untrusted_hop() {
        let remote: IpAddr = "10.0.0.2".parse().unwrap();
        let trusted = nets(&["10.0.0.0/8"]);
        let headers = headers("198.51.100.7, 10.0.0.5, 10.0.0.2");
        assert_eq!(
            client_ip(remote, &headers, &trusted).to_string(),
            "198.51.100.7"
        );
        assert_eq!(
            forwarded_for(&headers, remote, &trusted),
            "198.51.100.7, 10.0.0.5, 10.0.0.2, 10.0.0.2"
        );
    }

    #[test]
    fn rejects_malformed_elements() {
        let remote: IpAddr = "10.0.0.2".parse().unwrap();
        let trusted = nets(&["10.0.0.0/8"]);
        let headers = headers("not-an-ip");
        assert_eq!(client_ip(remote, &headers, &trusted), remote);
    }

    #[test]
    fn matches_dual_stack_and_bracketed_entries() {
        let remote: IpAddr = "::ffff:10.0.0.2".parse().unwrap();
        let trusted = nets(&["10.0.0.0/8"]);
        assert!(is_trusted(remote, &trusted));
        let headers = headers("[2001:db8::1]:443");
        assert_eq!(
            client_ip(remote, &headers, &trusted).to_string(),
            "2001:db8::1"
        );
    }
}
