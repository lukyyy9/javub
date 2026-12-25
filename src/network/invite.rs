//! Self-contained, mutually authenticated Iroh Jam Invite Codes (`JAM3-...`).
//!
//! Encodes:
//! - Host's 32-byte Ed25519 `EndpointId` (cryptographic identity — zero MITM!)
//! - 64-bit random `room_secret` (out-of-band key for mutual HMAC-SHA256 room authorization)
//! - Optional Home `RelayUrl` hint (for instant < 150 ms cross-NAT connection through Livebox /
//!   Bbox / Freebox / 4G without waiting on DNS propagation)
//! - Optional direct IPv4/IPv6 address hints (for instant < 1 ms LAN or offline localhost tests)
//! - CRC-8 integrity check (immediately detects truncated or mistyped codes)

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use iroh::{EndpointAddr, EndpointId, RelayUrl};

/// Binary format version byte for `JAM3-...` tickets.
const TICKET_VERSION: u8 = 3;

/// Maximum direct IP hints packed into a ticket to keep copy-paste codes compact.
const MAX_DIRECT_V4_HINTS: usize = 2;
const MAX_DIRECT_V6_HINTS: usize = 2;

/// Self-contained authenticated Iroh Jam Invite ticket (`JAM3-...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JamInvite {
    pub host_id: EndpointId,
    pub room_secret: [u8; 8],
    pub relay_url: Option<RelayUrl>,
    pub direct_addrs: Vec<SocketAddr>,
}

impl JamInvite {
    /// Builds a new invite ticket from the Host's live `EndpointAddr` and random 64-bit `room_secret`.
    pub fn from_endpoint_addr(addr: &EndpointAddr, room_secret: [u8; 8]) -> Self {
        let relay_url = addr.relay_urls().next().cloned();
        let mut v4_addrs = Vec::new();
        let mut v6_addrs = Vec::new();
        for &sa in addr.ip_addrs() {
            match sa.ip() {
                IpAddr::V4(ip)
                    if !ip.is_unspecified()
                        && v4_addrs.len() < MAX_DIRECT_V4_HINTS
                        && !v4_addrs.contains(&sa) =>
                {
                    v4_addrs.push(sa);
                }
                IpAddr::V6(ip)
                    if !ip.is_unspecified()
                        && v6_addrs.len() < MAX_DIRECT_V6_HINTS
                        && !v6_addrs.contains(&sa) =>
                {
                    v6_addrs.push(sa);
                }
                _ => {}
            }
        }
        let mut direct_addrs = v4_addrs;
        direct_addrs.extend(v6_addrs);
        Self {
            host_id: addr.id,
            room_secret,
            relay_url,
            direct_addrs,
        }
    }

    /// Reconstructs the `iroh::EndpointAddr` used to dial the Host (Relay + Direct IP hints).
    pub fn host_endpoint_addr(&self) -> EndpointAddr {
        let mut addr = EndpointAddr::new(self.host_id);
        if let Some(relay) = &self.relay_url {
            addr = addr.with_relay_url(relay.clone());
        }
        for &sa in &self.direct_addrs {
            addr = addr.with_ip_addr(sa);
        }
        addr
    }

    /// Short human-readable room tag derived from the Host's Ed25519 ID (for logs & UI).
    pub fn short_room_tag(&self) -> String {
        let b = self.host_id.as_bytes();
        format!("R{:02X}{:02X}{:02X}", b[0], b[1], b[2])
    }

    /// Encodes into a compact URL-safe Base64 string prefixed with `JAM3-`.
    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(96);
        raw.push(TICKET_VERSION);
        raw.extend_from_slice(self.host_id.as_bytes());
        raw.extend_from_slice(&self.room_secret);

        let relay_bytes = self
            .relay_url
            .as_ref()
            .map(|u| u.as_str().as_bytes())
            .unwrap_or(&[]);
        let relay_len = relay_bytes.len().min(255);
        raw.push(relay_len as u8);
        raw.extend_from_slice(&relay_bytes[..relay_len]);

        let v4s: Vec<(Ipv4Addr, u16)> = self
            .direct_addrs
            .iter()
            .filter_map(|sa| match sa.ip() {
                IpAddr::V4(ip) => Some((ip, sa.port())),
                IpAddr::V6(_) => None,
            })
            .take(MAX_DIRECT_V4_HINTS)
            .collect();
        raw.push(v4s.len() as u8);
        for (ip, port) in v4s {
            raw.extend_from_slice(&ip.octets());
            raw.extend_from_slice(&port.to_be_bytes());
        }

        let v6s: Vec<(Ipv6Addr, u16)> = self
            .direct_addrs
            .iter()
            .filter_map(|sa| match sa.ip() {
                IpAddr::V6(ip) => Some((ip, sa.port())),
                IpAddr::V4(_) => None,
            })
            .take(MAX_DIRECT_V6_HINTS)
            .collect();
        raw.push(v6s.len() as u8);
        for (ip, port) in v6s {
            raw.extend_from_slice(&ip.octets());
            raw.extend_from_slice(&port.to_be_bytes());
        }

        let crc = crc8(&raw);
        raw.push(crc);

        format!("JAM3-{}", encode_b64url(&raw))
    }

    /// Decodes a `JAM3-...` invite ticket (strips whitespace and optional `jamkyber://join/` prefix,
    /// verifies CRC-8 and Ed25519 `EndpointId` validity).
    pub fn decode(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        let stripped = trimmed
            .strip_prefix("jamkyber://join/")
            .or_else(|| trimmed.strip_prefix("JAMKYBER://JOIN/"))
            .unwrap_or(trimmed);

        let body = stripped
            .strip_prefix("JAM3-")
            .or_else(|| stripped.strip_prefix("jam3-"))?;
        let clean: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let raw = decode_b64url(&clean)?;

        // Minimum: version(1) + host_id(32) + secret(8) + relay_len(1) + v4_n(1) + v6_n(1) + crc(1) = 45
        if raw.len() < 45 {
            return None;
        }
        let expected_crc = *raw.last()?;
        let payload = &raw[..raw.len() - 1];
        if crc8(payload) != expected_crc {
            return None;
        }
        if payload[0] != TICKET_VERSION {
            return None;
        }

        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&payload[1..33]);
        let host_id = EndpointId::from_bytes(&id_bytes).ok()?;

        let mut room_secret = [0u8; 8];
        room_secret.copy_from_slice(&payload[33..41]);

        let mut pos = 41usize;
        let relay_len = *payload.get(pos)? as usize;
        pos += 1;
        if pos + relay_len > payload.len() {
            return None;
        }
        let relay_url = if relay_len > 0 {
            let s = std::str::from_utf8(&payload[pos..pos + relay_len]).ok()?;
            Some(s.parse::<RelayUrl>().ok()?)
        } else {
            None
        };
        pos += relay_len;

        let v4_count = *payload.get(pos)? as usize;
        pos += 1;
        let mut direct_addrs = Vec::with_capacity(v4_count + 2);
        for _ in 0..v4_count {
            if pos + 6 > payload.len() {
                return None;
            }
            let ip = Ipv4Addr::new(
                payload[pos],
                payload[pos + 1],
                payload[pos + 2],
                payload[pos + 3],
            );
            let port = u16::from_be_bytes([payload[pos + 4], payload[pos + 5]]);
            pos += 6;
            direct_addrs.push(SocketAddr::new(IpAddr::V4(ip), port));
        }

        let v6_count = *payload.get(pos)? as usize;
        pos += 1;
        for _ in 0..v6_count {
            if pos + 18 > payload.len() {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[pos..pos + 16]);
            let port = u16::from_be_bytes([payload[pos + 16], payload[pos + 17]]);
            pos += 18;
            direct_addrs.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port));
        }

        if pos != payload.len() {
            return None;
        }

        Some(Self {
            host_id,
            room_secret,
            relay_url,
            direct_addrs,
        })
    }
}

fn crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0x00;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_b64url(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(B64URL[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64URL[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(B64URL[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(B64URL[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64URL[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

fn decode_b64url_char(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn decode_b64url(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = (decode_b64url_char(bytes[i])? << 18)
            | (decode_b64url_char(bytes[i + 1])? << 12)
            | (decode_b64url_char(bytes[i + 2])? << 6)
            | decode_b64url_char(bytes[i + 3])?;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let v0 = decode_b64url_char(bytes[i])?;
        let v1 = decode_b64url_char(bytes[i + 1])?;
        if (v1 & 0x0F) != 0 {
            return None;
        }
        let n = (v0 << 18) | (v1 << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let v0 = decode_b64url_char(bytes[i])?;
        let v1 = decode_b64url_char(bytes[i + 1])?;
        let v2 = decode_b64url_char(bytes[i + 2])?;
        if (v2 & 0x03) != 0 {
            return None;
        }
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn jam3_iroh_invite_roundtrip_and_corruption_rejection() {
        let key = SecretKey::from_bytes(&[42u8; 32]);
        let relay: RelayUrl = "https://euw1-1.relay.iroh.network./".parse().unwrap();
        let addr = EndpointAddr::new(key.public())
            .with_relay_url(relay.clone())
            .with_ip_addr("192.168.1.20:5000".parse().unwrap())
            .with_ip_addr("[2a01:cb00:11f5::1]:5000".parse().unwrap());
        let secret = [0x11, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD];

        let inv = JamInvite::from_endpoint_addr(&addr, secret);
        let code = inv.encode();
        assert!(code.starts_with("JAM3-"));

        let decoded = JamInvite::decode(&code).expect("decode valid JAM3 invite");
        assert_eq!(decoded, inv);
        assert_eq!(decoded.relay_url, Some(relay));
        assert_eq!(decoded.host_endpoint_addr().id, key.public());

        // Tolerates whitespace and jamkyber://join/ URI prefix.
        let uri = format!("  jamkyber://join/{code} \n");
        assert_eq!(JamInvite::decode(&uri), Some(inv));

        // Corrupting a character fails CRC-8 cleanly.
        let mut bad = code.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'A' { 'B' } else { 'A' });
        assert_eq!(JamInvite::decode(&bad), None);

        // Old JAM2 / JAM / short codes are rejected cleanly.
        assert_eq!(JamInvite::decode("JAM2-1Y6M-E4AW"), None);
        assert_eq!(JamInvite::decode("GROOVE-42"), None);
    }
}
