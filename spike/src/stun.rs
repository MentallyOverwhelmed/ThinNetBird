//! STUN (RFC 5389) with the ICE short-term credentials, used for the
//! connectivity checks of the handshake.
//!
//! The current NetBird handshake is ICE based (pion/ice in the Go client):
//! ufrag/pwd of 16/32 alphanumeric characters, STUN connectivity checks with
//! short-term credentials and trickled candidates.
//!
//! Wire details, taken from the pion/ice implementation and verified against
//! the traffic of the official client:
//!
//! * The USERNAME of a check is `remote_ufrag:local_ufrag` (receiver first).
//! * The controlling agent includes USE-CANDIDATE in its checks, which is what
//!   makes the controlled peer nominate the pair.
//! * The MESSAGE-INTEGRITY is computed with the **remote** password (the peer
//!   knows our password, we know theirs) and covers the message up to the end
//!   of the attribute, with its value zeroed.
//! * The FINGERPRINT is a CRC-32 (IEEE) over the message with its own value
//!   zeroed.
//! * A response is authenticated with **our** password and carries no USERNAME.



/// The HMAC of SHA-1, the one of the short credentials of ICE.


pub const MAGIC_COOKIE: u32 = 0x2112A442;

pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS: u16 = 0x0101;
pub const BINDING_ERROR: u16 = 0x0111;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_UNKNOWN_ATTRIBUTES: u16 = 0x000A;
pub const ATTR_REALM: u16 = 0x0014;
pub const ATTR_NONCE: u16 = 0x0015;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_PRIORITY: u16 = 0x0024;
pub const ATTR_USE_CANDIDATE: u16 = 0x0025;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const ATTR_ICE_CONTROLLED: u16 = 0x8029;
pub const ATTR_ICE_CONTROLLING: u16 = 0x802A;

const HEADER_LEN: usize = 20;
const ATTR_HEADER_LEN: usize = 4;
const MI_LEN: usize = 24; // 4 bytes of header + 20 bytes of tag
const FP_LEN: usize = 8; // 4 bytes of header + 4 bytes of CRC
/// The FINGERPRINT value is XOR-ed with this constant (RFC 5389, 15.5).
const FINGERPRINT_XOR: u32 = 0x5354_554E;

/// ICE short-term credentials.
#[derive(Clone)]
pub struct IceCredentials {
    pub ufrag: String,
    pub pwd: String,
}

impl IceCredentials {
    /// Same as the upstream `GenerateICECredentials`: 16 alphanumeric
    /// characters for the ufrag and 32 for the password.
    pub fn generate() -> Self {
        const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        Self {
            ufrag: random_alpha(ALPHA, 16),
            pwd: random_alpha(ALPHA, 32),
        }
    }

    /// Parses the `ufrag:pwd` payload used in the signal offer/answer.
    pub fn parse(payload: &str) -> Option<Self> {
        let (u, p) = payload.split_once(':')?;
        if u.is_empty() || p.is_empty() {
            return None;
        }
        Some(Self {
            ufrag: u.to_string(),
            pwd: p.to_string(),
        })
    }
}

fn random_alpha(alpha: &[u8], n: usize) -> String {
    let mut buf = vec![0u8; n];
    unsafe {
        libc::getrandom(buf.as_mut_ptr() as *mut libc::c_void, n, 0);
    }
    buf.iter()
        .map(|b| alpha[*b as usize % alpha.len()] as char)
        .collect()
}

/// A parsed STUN message.
pub struct StunMessage {
    pub msg_type: u16,
    pub tx_id: [u8; 12],
    /// The USERNAME attribute (0x0006) of a request.
    pub username: Option<String>,
    /// The ICE role of the sender: true = controlling, false = controlled.
    pub is_controlling: Option<bool>,
    pub xor_mapped_address: Option<std::net::SocketAddr>,
    /// Where the MESSAGE-INTEGRITY starts.
    pub integrity: Option<usize>,
}

impl StunMessage {
    /// Returns true when the message looks like a STUN message.
    ///
    /// The type has to be one of the known STUN methods: a WireGuard packet
    /// starts with 0x0100, which would otherwise look like a STUN message.
    pub fn is_stun(data: &[u8]) -> bool {
        data.len() >= HEADER_LEN
            && data[0] & 0xC0 == 0
            && matches!(
                u16::from_be_bytes([data[0], data[1]]),
                BINDING_REQUEST | BINDING_SUCCESS | BINDING_ERROR
            )
    }

    /// Parses a STUN message (without verifying the integrity).
    pub fn parse(data: &[u8]) -> Option<StunMessage> {
        if data.len() < HEADER_LEN || !Self::is_stun(data) {
            return None;
        }
        let msg_type = u16::from_be_bytes([data[0], data[1]]);
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&data[8..20]);
        let mut username = None;
        let mut is_controlling = None;
        let mut xor_mapped = None;
        let mut integrity = None;

        let end = (HEADER_LEN + len).min(data.len());
        let mut off = HEADER_LEN;
        while off + ATTR_HEADER_LEN <= end {
            let ty = u16::from_be_bytes([data[off], data[off + 1]]);
            let alen = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
            if off + ATTR_HEADER_LEN + alen > end {
                break;
            }
            let value = &data[off + ATTR_HEADER_LEN..off + ATTR_HEADER_LEN + alen];
            match ty {
                ATTR_USERNAME => {
                    username = Some(String::from_utf8_lossy(value).into_owned());
                }
                ATTR_ICE_CONTROLLING => is_controlling = Some(true),
                ATTR_ICE_CONTROLLED => is_controlling = Some(false),
                ATTR_XOR_MAPPED_ADDRESS => {
                    xor_mapped = parse_xor_mapped(value);
                }
                ATTR_MESSAGE_INTEGRITY => {
                    // What follows is not covered by it, so it is not read.
                    integrity = Some(off);
                    break;
                }
                _ => {}
            }
            off += ATTR_HEADER_LEN + alen;
            // Attributes are padded to a multiple of 4 bytes.
            off += (4 - (alen % 4)) % 4;
        }

        Some(StunMessage {
            msg_type,
            tx_id,
            username,
            is_controlling,
            xor_mapped_address: xor_mapped,
            integrity,
        })
    }

    /// Verifies the MESSAGE-INTEGRITY of the message with the given password.
    pub fn verify_integrity(&self, data: &[u8], password: &str) -> bool {
        let Some(start) = self.integrity else {
            return false;
        };
        let (Some(covered), Some(tag)) = (
            data.get(..start),
            data.get(start + ATTR_HEADER_LEN..start + MI_LEN),
        ) else {
            return false;
        };
        let mut covered = covered.to_vec();
        patch_length(&mut covered, start - HEADER_LEN + MI_LEN);
        crate::sha1::equal(&compute_tag(&covered, password), tag)
    }
}

fn parse_xor_mapped(value: &[u8]) -> Option<std::net::SocketAddr> {
    if value.len() < 8 {
        return None;
    }
    let fam = value[1];
    let port = u16::from_be_bytes([value[2], value[3]]) ^ (MAGIC_COOKIE >> 16) as u16;
    match fam {
        0x01 => {
            let cookie = MAGIC_COOKIE.to_be_bytes();
            let mut ip = [0u8; 4];
            for i in 0..4 {
                ip[i] = value[4 + i] ^ cookie[i];
            }
            Some(std::net::SocketAddr::from((ip, port)))
        }
        0x02 => {
            if value.len() < 20 {
                return None;
            }
            let cookie = MAGIC_COOKIE.to_be_bytes();
            let mut ip = [0u8; 16];
            for i in 0..16 {
                ip[i] = value[4 + i] ^ cookie[i % 4];
            }
            Some(std::net::SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

/// Builds a STUN binding request with ICE short-term credentials.
///
/// The layout follows the one of pion/ice:
///
/// ```text
/// USERNAME | ICE-CONTROLLING | PRIORITY | [USE-CANDIDATE] | MESSAGE-INTEGRITY | FINGERPRINT
/// ```
pub fn binding_request(
    creds: &IceCredentials,
    remote_ufrag: &str,
    remote_pwd: &str,
    tx_id: &[u8; 12],
    priority: u32,
    controlling: bool,
) -> Vec<u8> {
    // The USERNAME of a check carries the ufrag of the receiver first and the
    // one of the sender second: the peer checks it against its own ufrag
    // followed by ours.
    let username = format!("{}:{}", remote_ufrag, creds.ufrag);

    let mut attrs: Vec<u8> = Vec::new();
    push_attr(&mut attrs, ATTR_USERNAME, username.as_bytes());
    if controlling {
        push_attr(&mut attrs, ATTR_ICE_CONTROLLING, &0u64.to_be_bytes());
    } else {
        push_attr(&mut attrs, ATTR_ICE_CONTROLLED, &0u64.to_be_bytes());
    }
    push_attr(&mut attrs, ATTR_PRIORITY, &priority.to_be_bytes());
    if controlling {
        // Controlled peers take a check as a nomination only when this flag is
        // present, exactly like pion/ice does.
        push_attr(&mut attrs, ATTR_USE_CANDIDATE, &[]);
    }

    let mut msg = Vec::with_capacity(HEADER_LEN + attrs.len() + MI_LEN + FP_LEN + 64);
    msg.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes()); // length, patched below
    msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(tx_id);
    msg.extend_from_slice(&attrs);

    // MESSAGE-INTEGRITY.
    //
    // The HMAC covers the message up to the attribute preceding the
    // MESSAGE-INTEGRITY (its own header is not part of the input), with the
    // length of the header adjusted to include the MESSAGE-INTEGRITY
    // attribute. This is what pion/stun computes and verifies.
    let hmac_end = msg.len();
    patch_length(&mut msg, hmac_end - HEADER_LEN + MI_LEN);
    let tag = compute_tag(&msg[..hmac_end], remote_pwd);
    msg.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
    msg.extend_from_slice(&20u16.to_be_bytes());
    msg.extend_from_slice(&tag);

    // FINGERPRINT: the CRC-32 of the message up to (and excluding) this
    // attribute, XOR-ed with 0x5354554e, with the length of the header
    // adjusted to include the attribute.
    let fp_start = msg.len();
    patch_length(&mut msg, fp_start - HEADER_LEN + FP_LEN);
    let crc = crc32_ieee(&msg[..fp_start]) ^ FINGERPRINT_XOR;
    msg.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    msg.extend_from_slice(&4u16.to_be_bytes());
    msg.extend_from_slice(&crc.to_be_bytes());

    let total = msg.len() - HEADER_LEN;
    patch_length(&mut msg, total);

    msg
}

/// Builds a STUN binding success response.
///
/// The layout follows the one of pion/ice:
///
/// ```text
/// XOR-MAPPED-ADDRESS | MESSAGE-INTEGRITY | FINGERPRINT
/// ```
pub fn binding_success(
    tx_id: &[u8; 12],
    mapped: std::net::SocketAddr,
    local_pwd: &str,
) -> Vec<u8> {
    let mut attrs: Vec<u8> = Vec::new();
    // XOR-MAPPED-ADDRESS
    let mut addr: Vec<u8> = Vec::new();
    match mapped.ip() {
        std::net::IpAddr::V4(v4) => {
            addr.push(0);
            addr.push(0x01);
            addr.extend_from_slice(&(mapped.port() ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
            let cookie = MAGIC_COOKIE.to_be_bytes();
            for i in 0..4 {
                addr.push(v4.octets()[i] ^ cookie[i]);
            }
        }
        std::net::IpAddr::V6(v6) => {
            addr.push(0);
            addr.push(0x02);
            addr.extend_from_slice(&(mapped.port() ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
            let cookie = MAGIC_COOKIE.to_be_bytes();
            for i in 0..16 {
                addr.push(v6.octets()[i] ^ cookie[i % 4]);
            }
        }
    }
    push_attr(&mut attrs, ATTR_XOR_MAPPED_ADDRESS, &addr);

    let mut msg = Vec::with_capacity(HEADER_LEN + attrs.len() + MI_LEN + FP_LEN + 64);
    msg.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(tx_id);
    msg.extend_from_slice(&attrs);

    // MESSAGE-INTEGRITY
    let hmac_end = msg.len();
    patch_length(&mut msg, hmac_end - HEADER_LEN + MI_LEN);
    let tag = compute_tag(&msg[..hmac_end], local_pwd);
    msg.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
    msg.extend_from_slice(&20u16.to_be_bytes());
    msg.extend_from_slice(&tag);

    // FINGERPRINT
    let fp_start = msg.len();
    patch_length(&mut msg, fp_start - HEADER_LEN + FP_LEN);
    let crc = crc32_ieee(&msg[..fp_start]) ^ FINGERPRINT_XOR;
    msg.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    msg.extend_from_slice(&4u16.to_be_bytes());
    msg.extend_from_slice(&crc.to_be_bytes());

    let total = msg.len() - HEADER_LEN;
    patch_length(&mut msg, total);

    msg
}

/// Computes the MESSAGE-INTEGRITY tag over the message.
fn compute_tag(data: &[u8], password: &str) -> [u8; 20] {
    crate::sha1::hmac_sha1(password.as_bytes(), data)
}

/// Patches the length field of a STUN message.
fn patch_length(msg: &mut [u8], len: usize) {
    msg[2..4].copy_from_slice(&(len as u16).to_be_bytes());
}

/// Pushes a STUN attribute with its 4 byte padding.
fn push_attr(out: &mut Vec<u8>, ty: u16, value: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// CRC-32 (IEEE) as used by the STUN FINGERPRINT attribute.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr_types(msg: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
        let end = (HEADER_LEN + len).min(msg.len());
        let mut out = Vec::new();
        let mut off = HEADER_LEN;
        while off + ATTR_HEADER_LEN <= end {
            let ty = u16::from_be_bytes([msg[off], msg[off + 1]]);
            let alen = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
            out.push(ty);
            off += ATTR_HEADER_LEN + alen + (4 - alen % 4) % 4;
        }
        out
    }

    fn attr_value<'a>(msg: &'a [u8], want: u16) -> Option<&'a [u8]> {
        let len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
        let end = (HEADER_LEN + len).min(msg.len());
        let mut off = HEADER_LEN;
        while off + ATTR_HEADER_LEN <= end {
            let ty = u16::from_be_bytes([msg[off], msg[off + 1]]);
            let alen = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
            if off + ATTR_HEADER_LEN + alen > end {
                break;
            }
            if ty == want {
                return Some(&msg[off + ATTR_HEADER_LEN..off + ATTR_HEADER_LEN + alen]);
            }
            off += ATTR_HEADER_LEN + alen + (4 - alen % 4) % 4;
        }
        None
    }

    fn creds(ufrag: &str, pwd: &str) -> IceCredentials {
        IceCredentials {
            ufrag: ufrag.to_string(),
            pwd: pwd.to_string(),
        }
    }

    #[test]
    fn binding_request_uses_receiver_first_username_and_nominates_when_controlling() {
        let local = creds("localufrag123456", "localpassword");
        let remote = creds("remoteufrag12345", "remotepassword");
        let tx = [7u8; 12];

        let controlling = binding_request(&local, &remote.ufrag, &remote.pwd, &tx, 1234, true);
        assert_eq!(
            attr_value(&controlling, ATTR_USERNAME),
            Some(b"remoteufrag12345:localufrag123456".as_slice())
        );
        let types = attr_types(&controlling);
        assert!(types.contains(&ATTR_ICE_CONTROLLING));
        assert!(types.contains(&ATTR_USE_CANDIDATE));
        assert!(types.contains(&ATTR_MESSAGE_INTEGRITY));
        assert!(types.contains(&ATTR_FINGERPRINT));
        assert!(!types.contains(&0x8100));

        let controlled = binding_request(&local, &remote.ufrag, &remote.pwd, &tx, 1234, false);
        let types = attr_types(&controlled);
        assert!(types.contains(&ATTR_ICE_CONTROLLED));
        assert!(!types.contains(&ATTR_USE_CANDIDATE));
    }

    #[test]
    fn binding_success_has_no_mirror_attribute() {
        let resp = binding_success(
            &[3u8; 12],
            "203.0.113.7:51820".parse().unwrap(),
            "localpassword",
        );
        let types = attr_types(&resp);
        assert_eq!(types, vec![ATTR_XOR_MAPPED_ADDRESS, ATTR_MESSAGE_INTEGRITY, ATTR_FINGERPRINT]);
    }

    #[test]
    fn parse_ignores_unknown_attributes_without_mirror() {
        let msg = binding_request(
            &creds("a", "b"),
            "c",
            "d",
            &[1u8; 12],
            1,
            true,
        );
        let parsed = StunMessage::parse(&msg).unwrap();
        assert_eq!(parsed.username.as_deref(), Some("c:a"));
        assert_eq!(parsed.is_controlling, Some(true));
        assert!(parsed.integrity.is_some());
    }

    /// The sample request of RFC 5769, section 2.1.
    #[test]
    fn the_integrity_of_the_sample_request_is_right() {
        let hex = "\
            000100582112a442b7e7a701bc34d686fa87dfae802200105354554e20746573\
            7420636c69656e74002400046e0001ff80290008932ff9b151263b3600060009\
            6576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249\
            c1b571a280280004e57a3bcf";
        let mut data: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let password = "VOkJxbRl1RmTxUk/WvJxBt";
        let valid = |data: &[u8], password: &str| {
            StunMessage::parse(data).unwrap().verify_integrity(data, password)
        };
        assert!(valid(&data, password));
        assert!(!valid(&data, "another"));
        data[30] ^= 1;
        assert!(!valid(&data, password));
    }

    #[test]
    fn a_message_without_integrity_is_not_valid() {
        let mut data = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        data.extend_from_slice(&[1; 12]);
        assert!(!StunMessage::parse(&data).unwrap().verify_integrity(&data, ""));
    }
}
