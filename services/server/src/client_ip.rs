//! Canonical client-IP extraction behind an explicitly configured proxy chain.
//!
//! `X-Forwarded-For` is attacker-controlled unless every hop between the
//! relayer and the caller is known. The safe default therefore trusts zero
//! proxy hops and uses only the TCP peer address.
//!
//! A deployment behind an edge that overwrites a single-IP header (Cloudflare's
//! `CF-Connecting-IP`) can trust that header instead. It is only safe when the
//! origin accepts traffic from that edge alone, e.g. a Cloud Armor policy that
//! admits only Cloudflare's ranges; otherwise any caller can set it.

use axum::http::{HeaderMap, HeaderName};
use std::net::{IpAddr, SocketAddr};

/// Where the relayer reads the client IP from (`TRUSTED_CLIENT_IP_HEADER`,
/// `TRUSTED_PROXY_HOPS`).
#[derive(Debug, Clone, Default)]
pub struct ClientIpSource {
    /// A header set by a trusted edge that carries exactly the client IP.
    /// When it is present and valid it wins over `X-Forwarded-For`.
    pub trusted_header: Option<HeaderName>,
    /// Reverse-proxy hops trusted to append/sanitize X-Forwarded-For. Zero
    /// ignores caller-supplied XFF and uses the direct peer address.
    pub trusted_proxy_hops: usize,
}

impl ClientIpSource {
    /// X-Forwarded-For hops only, no trusted header (tests).
    #[cfg(test)]
    pub fn with_hops(trusted_proxy_hops: usize) -> Self {
        Self {
            trusted_header: None,
            trusted_proxy_hops,
        }
    }

    /// Read `TRUSTED_CLIENT_IP_HEADER` and `TRUSTED_PROXY_HOPS`. An invalid
    /// header name panics at startup rather than silently trusting nothing.
    pub fn from_env() -> Self {
        let trusted_header = std::env::var("TRUSTED_CLIENT_IP_HEADER")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .map(|value| {
                HeaderName::from_bytes(value.as_bytes()).unwrap_or_else(|_| {
                    panic!("TRUSTED_CLIENT_IP_HEADER={value:?} is not a valid header name")
                })
            });
        let trusted_proxy_hops = std::env::var("TRUSTED_PROXY_HOPS")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .filter(|hops| *hops <= 32)
            .unwrap_or(0);
        Self {
            trusted_header,
            trusted_proxy_hops,
        }
    }
}

/// Resolve the client IP. A configured trusted header wins when it holds
/// exactly one valid IP; a missing, repeated or malformed header falls through
/// to the X-Forwarded-For rules below.
///
/// X-Forwarded-For is read from the right-hand (trusted) side of the chain.
/// `trusted_proxy_hops = 0` ignores XFF entirely. A value of `1` means the
/// direct peer is a trusted proxy and its right-most XFF entry is the client.
/// If the selected entry is malformed or the chain is too short, fall back to
/// the direct peer without shifting trust to another entry.
pub fn canonical_client_ip(
    headers: &HeaderMap,
    peer: SocketAddr,
    source: &ClientIpSource,
) -> IpAddr {
    if let Some(ip) = source
        .trusted_header
        .as_ref()
        .and_then(|name| trusted_header_ip(headers, name))
    {
        return ip;
    }

    let peer_ip = peer.ip();
    let trusted_proxy_hops = source.trusted_proxy_hops;
    if trusted_proxy_hops == 0 {
        return peer_ip;
    }

    let mut forwarded = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(value) = value.to_str() else {
            return peer_ip;
        };
        // Preserve empty/malformed positions: dropping one could shift a
        // spoofed entry into the trusted slot. The selected slot is parsed
        // below and any invalid value falls back to the direct peer.
        forwarded.extend(value.split(',').map(str::trim));
    }

    forwarded
        .len()
        .checked_sub(trusted_proxy_hops)
        .and_then(|index| forwarded.get(index))
        .and_then(|candidate| candidate.parse::<IpAddr>().ok())
        .unwrap_or(peer_ip)
}

/// The IP in a trusted single-value header, or `None` when the header is
/// absent, repeated, not UTF-8 or not one IP.
fn trusted_header_ip(headers: &HeaderMap, name: &HeaderName) -> Option<IpAddr> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()?.trim().parse::<IpAddr>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(xff: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(value) = xff {
            headers.insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    fn hops(trusted_proxy_hops: usize) -> ClientIpSource {
        ClientIpSource {
            trusted_header: None,
            trusted_proxy_hops,
        }
    }

    fn cf_header() -> ClientIpSource {
        ClientIpSource {
            trusted_header: Some(HeaderName::from_static("cf-connecting-ip")),
            trusted_proxy_hops: 0,
        }
    }

    #[test]
    fn trusted_header_wins_over_xff_and_peer() {
        let peer = "10.0.0.5:443".parse().unwrap();
        let mut headers = headers(Some("192.0.2.66, 35.191.0.1"));
        headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.7"));
        assert_eq!(
            canonical_client_ip(&headers, peer, &cf_header()),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn trusted_header_supports_ipv6() {
        let peer = "10.0.0.5:443".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("2001:db8::1"));
        assert_eq!(
            canonical_client_ip(&headers, peer, &cf_header()),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn missing_or_malformed_trusted_header_falls_back_to_peer() {
        let peer = "10.0.0.5:443".parse().unwrap();
        assert_eq!(
            canonical_client_ip(&HeaderMap::new(), peer, &cf_header()),
            peer.ip()
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("198.51.100.7, 192.0.2.66"),
        );
        assert_eq!(canonical_client_ip(&headers, peer, &cf_header()), peer.ip());
    }

    #[test]
    fn repeated_trusted_header_is_not_trusted() {
        let peer = "10.0.0.5:443".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.7"));
        headers.append("cf-connecting-ip", HeaderValue::from_static("192.0.2.66"));
        assert_eq!(canonical_client_ip(&headers, peer, &cf_header()), peer.ip());
    }

    #[test]
    fn unconfigured_header_is_ignored() {
        let peer = "203.0.113.9:443".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.7"));
        assert_eq!(canonical_client_ip(&headers, peer, &hops(0)), peer.ip());
    }

    #[test]
    fn zero_trusted_hops_ignores_spoofed_xff() {
        let peer = "203.0.113.9:443".parse().unwrap();
        assert_eq!(
            canonical_client_ip(&headers(Some("198.51.100.7")), peer, &hops(0)),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn one_trusted_proxy_selects_from_the_right() {
        let peer = "10.0.0.5:443".parse().unwrap();
        assert_eq!(
            canonical_client_ip(&headers(Some("198.51.100.7")), peer, &hops(1)),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn attacker_prepended_values_do_not_change_selected_client() {
        let peer = "10.0.0.5:443".parse().unwrap();
        assert_eq!(
            canonical_client_ip(
                &headers(Some("192.0.2.66, 192.0.2.67, 198.51.100.7")),
                peer,
                &hops(1),
            ),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn malformed_prepended_entries_do_not_change_selected_client() {
        let peer = "10.0.0.5:443".parse().unwrap();
        let resolved =
            canonical_client_ip(&headers(Some("not-an-ip, 198.51.100.7")), peer, &hops(1));
        assert_eq!(resolved, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn malformed_selected_hop_falls_back_to_direct_peer() {
        let peer = "10.0.0.5:443".parse().unwrap();
        assert_eq!(
            canonical_client_ip(&headers(Some("198.51.100.7, also-invalid")), peer, &hops(1)),
            peer.ip()
        );
    }

    #[test]
    fn ipv6_is_supported() {
        let peer = "[2001:db8::2]:443".parse().unwrap();
        assert_eq!(
            canonical_client_ip(&headers(Some("2001:db8::1")), peer, &hops(1)),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn insufficient_chain_falls_back_to_direct_peer() {
        let peer = "10.0.0.5:443".parse().unwrap();
        assert_eq!(
            canonical_client_ip(&headers(Some("198.51.100.7")), peer, &hops(2)),
            peer.ip()
        );
    }
}
