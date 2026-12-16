//! The client's address behind a load balancer (#451). The statistics page
//! sits on a private address behind the edge's balancer, so the TCP peer is
//! the balancer, not the client. Its `X-Forwarded-For` names the client, but
//! the header is believed only from a peer inside a configured trusted range
//! (`--web-trusted-proxy`). From any other peer the header is ignored and the
//! peer's own address is used, so a client cannot choose the address it is
//! logged under by sending the header itself.
//!
//! The address is for the security stream only (ADR-0022, #472): it is never
//! written to the app log.

use std::net::IpAddr;

/// One range: an address and its prefix length (`10.20.0.0/24`, or a single
/// address with no `/`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parse `ADDR` or `ADDR/PREFIX`, IPv4 or IPv6.
    #[mvl::total]
    pub fn parse(value: &str) -> Result<Cidr, String> {
        let (addr, prefix) = match value.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (value, None),
        };
        let net: IpAddr = addr
            .parse()
            .map_err(|_| format!("not an address or range: {value}"))?;
        let longest = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => longest,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= longest)
                .ok_or_else(|| format!("bad prefix length in {value}"))?,
        };
        Ok(Cidr { net, prefix })
    }

    /// Whether `ip` is inside the range. An address of the other family is not.
    #[mvl::total]
    pub fn contains(&self, ip: IpAddr) -> bool {
        // `checked_shl` by the full width is None: a prefix of 0 keeps no bits.
        match (self.net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(u32::from(32u8.saturating_sub(self.prefix)))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(u32::from(128u8.saturating_sub(self.prefix)))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// The trusted ranges. The default trusts nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trusted(Vec<Cidr>);

impl Trusted {
    #[mvl::total]
    pub fn new(ranges: Vec<Cidr>) -> Trusted {
        Trusted(ranges)
    }

    /// Whether a peer at `ip` may vouch for a forwarded address.
    #[mvl::total]
    pub fn trusts(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|range| range.contains(ip))
    }
}

/// The client's address for one request. With no trusted peer, or no header,
/// or a header that is not a list of addresses, it is the peer's address.
/// Otherwise it is the rightmost address in `X-Forwarded-For` that is not
/// trusted: the one the last balancer outside the trusted set wrote. If every
/// entry is trusted, the leftmost one.
#[mvl::total]
pub fn client_addr(
    peer: Option<IpAddr>,
    forwarded: Option<&str>,
    trusted: &Trusted,
) -> Option<IpAddr> {
    let peer = peer?;
    let Some(list) = forwarded.filter(|_| trusted.trusts(peer)) else {
        return Some(peer);
    };
    let mut leftmost = None;
    for entry in list.rsplit(',') {
        let Ok(ip) = entry.trim().parse::<IpAddr>() else {
            return Some(peer);
        };
        if !trusted.trusts(ip) {
            return Some(ip);
        }
        leftmost = Some(ip);
    }
    leftmost.or(Some(peer))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[mvl::partial]
    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address")
    }

    #[mvl::partial]
    fn lb() -> Trusted {
        Trusted::new(vec![Cidr::parse("10.20.0.0/24").expect("test range")])
    }

    #[test]
    #[mvl::partial]
    fn a_range_contains_its_addresses_only() {
        let range = Cidr::parse("10.20.0.0/24").expect("test range");
        assert!(range.contains(ip("10.20.0.7")));
        assert!(range.contains(ip("10.20.0.255")));
        assert!(!range.contains(ip("10.20.1.1")));
        assert!(!range.contains(ip("::1")));
    }

    #[test]
    #[mvl::partial]
    fn a_bare_address_is_a_range_of_one() {
        let one = Cidr::parse("192.168.1.9").expect("test range");
        assert!(one.contains(ip("192.168.1.9")));
        assert!(!one.contains(ip("192.168.1.10")));
    }

    #[test]
    #[mvl::partial]
    fn prefix_zero_contains_everything_of_its_family() {
        let all = Cidr::parse("0.0.0.0/0").expect("test range");
        assert!(all.contains(ip("8.8.8.8")));
        assert!(!all.contains(ip("::1")));
    }

    #[test]
    #[mvl::partial]
    fn a_prefix_longer_than_the_family_is_refused() {
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("::1/129").is_err());
        assert!(Cidr::parse("not-an-address").is_err());
    }

    #[test]
    #[mvl::partial]
    fn a_spoofed_header_from_an_untrusted_peer_is_ignored() {
        let got = client_addr(Some(ip("198.51.100.2")), Some("203.0.113.9"), &lb());
        assert_eq!(got, Some(ip("198.51.100.2")));
    }

    #[test]
    #[mvl::partial]
    fn a_trusted_peer_gives_the_client_it_forwarded() {
        let got = client_addr(Some(ip("10.20.0.5")), Some("203.0.113.9"), &lb());
        assert_eq!(got, Some(ip("203.0.113.9")));
    }

    #[test]
    #[mvl::partial]
    fn with_two_hops_the_rightmost_untrusted_address_wins() {
        // The client wrote the leftmost entry; the trusted balancer appended the
        // address it saw. Only the rightmost untrusted one is believed.
        let got = client_addr(
            Some(ip("10.20.0.5")),
            Some("1.2.3.4, 203.0.113.9, 10.20.0.7"),
            &lb(),
        );
        assert_eq!(got, Some(ip("203.0.113.9")));
    }

    #[test]
    #[mvl::partial]
    fn a_header_that_is_not_addresses_falls_back_to_the_peer() {
        let got = client_addr(Some(ip("10.20.0.5")), Some("nonsense"), &lb());
        assert_eq!(got, Some(ip("10.20.0.5")));
    }

    #[test]
    #[mvl::partial]
    fn no_header_or_no_peer_gives_the_peer() {
        assert_eq!(
            client_addr(Some(ip("10.20.0.5")), None, &lb()),
            Some(ip("10.20.0.5"))
        );
        assert_eq!(client_addr(None, Some("203.0.113.9"), &lb()), None);
    }
}
