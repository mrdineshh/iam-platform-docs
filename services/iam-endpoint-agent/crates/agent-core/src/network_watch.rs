//! Notices that the laptop has moved to another network, so the platform can be told at once instead of at the next heartbeat
//! (docs/specs/device-network-check-SPEC.md). The platform, not the agent, decides what the new network means: the agent only says
//! "something changed" by sending a heartbeat, and the platform reads the laptop's public IP from that request itself.
//!
//! Platform-agnostic and dependency-free: the local outbound address is read with a UDP "connect", which asks the operating system
//! which local address it would use to reach the internet and sends no packet at all.

use std::net::UdpSocket;

/// The address this laptop currently uses to reach the internet (Wi-Fi, cable, hotspot or VPN), or `None` while it has no usable route.
pub fn local_outbound_address() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    // No packet is sent: connecting a UDP socket only selects the route.
    socket.connect("8.8.8.8:80").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    if ip.is_unspecified() || ip.is_loopback() {
        return None;
    }
    Some(ip.to_string())
}

/// Remembers the last address seen and says when it changes. Being offline is not a change: the last known address is kept, so coming
/// back on the same network does not count, and coming back on a different one does.
#[derive(Debug, Default)]
pub struct NetworkChangeTracker {
    last: Option<String>,
}

impl NetworkChangeTracker {
    /// `true` when `current` is a different address from the last one seen. The very first observation only sets the baseline.
    pub fn observe(&mut self, current: Option<String>) -> bool {
        let Some(current) = current else { return false };
        match self.last.replace(current.clone()) {
            None => false,
            Some(previous) => previous != current,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[test]
    fn the_first_address_is_only_the_baseline() {
        let mut t = NetworkChangeTracker::default();
        assert!(!t.observe(addr("192.168.1.20")));
    }

    #[test]
    fn the_same_address_is_not_a_change() {
        let mut t = NetworkChangeTracker::default();
        t.observe(addr("192.168.1.20"));
        assert!(!t.observe(addr("192.168.1.20")));
    }

    #[test]
    fn a_different_address_is_a_change_once() {
        let mut t = NetworkChangeTracker::default();
        t.observe(addr("192.168.1.20"));
        assert!(t.observe(addr("10.20.30.4")));
        assert!(!t.observe(addr("10.20.30.4")));
    }

    #[test]
    fn being_offline_is_not_a_change_and_the_last_address_is_kept() {
        let mut t = NetworkChangeTracker::default();
        t.observe(addr("192.168.1.20"));
        assert!(!t.observe(None));
        // Back on the same network: nothing changed.
        assert!(!t.observe(addr("192.168.1.20")));
        // Offline, then on a different network: a change.
        assert!(!t.observe(None));
        assert!(t.observe(addr("172.20.10.2")));
    }

    #[test]
    fn reading_the_local_address_never_panics_and_is_never_loopback() {
        if let Some(a) = local_outbound_address() {
            let ip: std::net::IpAddr = a.parse().expect("a parseable address");
            assert!(!ip.is_loopback() && !ip.is_unspecified());
        }
    }
}
