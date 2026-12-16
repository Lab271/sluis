//! The client address behind a load balancer (#451). The web listener can sit
//! on a private address in front of an ALB; its peer is then the balancer, not
//! the person. The balancer appends the address it saw to `X-Forwarded-For`,
//! so the last entry is the client. That header is believed only when the
//! peer is inside the configured `web-trusted-proxy` network: from anywhere
//! else it is ignored, so a client cannot spoof its own address.

use super::request::RequestHead;
use std::net::{IpAddr, SocketAddr};

/// A network the balancer's connections come from: `10.0.0.0/24`, or a single
/// address (`10.0.0.5`, a `/32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedProxy {
    net: IpAddr,
    prefix: u8,
}

impl TrustedProxy {
    /// Read `ADDRESS` or `ADDRESS/PREFIX`, IPv4 or IPv6.
    #[mvl::total]
    pub fn parse(text: &str) -> Result<TrustedProxy, String> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let net: IpAddr = address
            .parse()
            .map_err(|_| format!("{text} is not an IP address or CIDR network"))?;
        let longest = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => longest,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= longest)
                .ok_or_else(|| format!("{text} has no valid prefix length (0 to {longest})"))?,
        };
        Ok(TrustedProxy { net, prefix })
    }

    /// Whether `ip` is inside this network. An IPv4 address never matches an
    /// IPv6 network, or the reverse.
    #[mvl::total]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => masked_eq(
                u128::from(u32::from(net)),
                u128::from(u32::from(ip)),
                32,
                self.prefix,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                masked_eq(u128::from(net), u128::from(ip), 128, self.prefix)
            }
            _ => false,
        }
    }
}

/// Whether the top `prefix` bits of `a` and `b` agree, of a `width`-bit value.
#[mvl::total]
fn masked_eq(a: u128, b: u128, width: u8, prefix: u8) -> bool {
    let host = u32::from(width.saturating_sub(prefix));
    let mask = u128::MAX.checked_shl(host).unwrap_or(0);
    (a & mask) == (b & mask)
}

/// Who a web request is from: the balancer's `X-Forwarded-For` client when
/// the peer is trusted and the header names an address, else the peer itself.
#[mvl::total]
pub fn client_addr(
    trusted: Option<&TrustedProxy>,
    peer: Option<SocketAddr>,
    head: &RequestHead,
) -> Option<IpAddr> {
    let peer_ip = peer.map(|a| a.ip());
    let forwarded = match (trusted, peer_ip) {
        (Some(net), Some(ip)) if net.contains(ip) => head.header("X-Forwarded-For"),
        _ => None,
    };
    forwarded
        .and_then(|value| value.rsplit(',').next())
        .and_then(|last| last.trim().parse::<IpAddr>().ok())
        .or(peer_ip)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[mvl::partial]
    fn head(xff: Option<&str>) -> RequestHead {
        let mut h = RequestHead::get("/");
        if let Some(v) = xff {
            h.headers
                .push(("X-Forwarded-For".to_string(), v.to_string()));
        }
        h
    }

    #[mvl::partial]
    fn sock(ip: &str) -> Option<SocketAddr> {
        Some(SocketAddr::new(ip.parse().unwrap(), 4000))
    }

    #[test]
    #[mvl::partial]
    fn a_cidr_contains_its_hosts_and_not_others() {
        let net = TrustedProxy::parse("10.0.0.0/24").unwrap();
        assert!(net.contains("10.0.0.7".parse().unwrap()));
        assert!(!net.contains("10.0.1.7".parse().unwrap()));
        assert!(!net.contains("::1".parse().unwrap()));
    }

    #[test]
    #[mvl::partial]
    fn a_bare_address_is_a_single_host() {
        let host = TrustedProxy::parse("10.0.0.5").unwrap();
        assert!(host.contains("10.0.0.5".parse().unwrap()));
        assert!(!host.contains("10.0.0.6".parse().unwrap()));
    }

    #[test]
    #[mvl::partial]
    fn a_zero_prefix_matches_everything_of_its_family() {
        let any = TrustedProxy::parse("0.0.0.0/0").unwrap();
        assert!(any.contains("203.0.113.9".parse().unwrap()));
        assert!(!any.contains("::1".parse().unwrap()));
    }

    #[test]
    #[mvl::partial]
    fn bad_networks_are_refused() {
        assert!(TrustedProxy::parse("10.0.0.0/33").is_err());
        assert!(TrustedProxy::parse("nonsense").is_err());
        assert!(TrustedProxy::parse("10.0.0.0/x").is_err());
    }

    #[test]
    #[mvl::partial]
    fn the_forwarded_client_is_believed_from_the_trusted_network() {
        let net = TrustedProxy::parse("10.0.0.0/24");
        let net = net.unwrap();
        let h = head(Some("198.51.100.7"));
        assert_eq!(
            client_addr(Some(&net), sock("10.0.0.9"), &h),
            Some("198.51.100.7".parse().unwrap())
        );
    }

    #[test]
    #[mvl::partial]
    fn the_last_forwarded_entry_wins_over_a_spoofed_first_one() {
        let net = TrustedProxy::parse("10.0.0.0/24").unwrap();
        let h = head(Some("192.0.2.66, 198.51.100.7"));
        assert_eq!(
            client_addr(Some(&net), sock("10.0.0.9"), &h),
            Some("198.51.100.7".parse().unwrap())
        );
    }

    #[test]
    #[mvl::partial]
    fn a_header_from_an_untrusted_peer_is_ignored() {
        let net = TrustedProxy::parse("10.0.0.0/24").unwrap();
        let h = head(Some("192.0.2.66"));
        assert_eq!(
            client_addr(Some(&net), sock("203.0.113.5"), &h),
            Some("203.0.113.5".parse().unwrap())
        );
    }

    #[test]
    #[mvl::partial]
    fn without_a_network_the_peer_is_the_client() {
        let h = head(Some("192.0.2.66"));
        assert_eq!(
            client_addr(None, sock("10.0.0.9"), &h),
            Some("10.0.0.9".parse().unwrap())
        );
    }

    #[test]
    #[mvl::partial]
    fn a_garbled_forwarded_entry_falls_back_to_the_peer() {
        let net = TrustedProxy::parse("10.0.0.0/24").unwrap();
        let h = head(Some("not-an-address"));
        assert_eq!(
            client_addr(Some(&net), sock("10.0.0.9"), &h),
            Some("10.0.0.9".parse().unwrap())
        );
    }
}
