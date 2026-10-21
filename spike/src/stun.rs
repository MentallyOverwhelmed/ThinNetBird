//! STUN (RFC 5389) para los connectivity checks de ICE.
//!
//! El handshake actual de NetBird usa ICE (pion/ice v4 en el cliente Go):
//! ufrag/pwd de 16/32 caracteres, y checks de conectividad STUN con
//! credenciales de corto plazo (MESSAGE-INTEGRITY = HMAC-SHA1 con el pwd).
//!
//! Referencia: `client/internal/peer/ice/agent.go` del upstream.

use ring::hmac;

/// Atributos STUN que se usan.
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub const MAGIC_COOKIE: u32 = 0x2112A442;

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;

/// Credenciales ICE de corto plazo.
pub struct IceCredentials {
    pub ufrag: String,
    pub pwd: String,
}

impl IceCredentials {
    /// Equivalente a `GenerateICECredentials`: 16 chars alfanuméricos y 32.
    pub fn generate() -> Self {
        const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        Self {
            ufrag: random_alpha(ALPHA, 16),
            pwd: random_alpha(ALPHA, 32),
        }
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

/// Construye un Binding Request con USERNAME y MESSAGE-INTEGRITY.
pub fn binding_request(
    creds: &IceCredentials,
    remote_ufrag: &str,
    remote_pwd: &str,
    transaction_id: &[u8; 12],
    tx_id_out: &mut [u8; 12],
) -> Vec<u8> {
    tx_id_out.copy_from_slice(transaction_id);

    let mut attrs = Vec::new();
    // USERNAME = local_ufrag:remote_ufrag
    let username = format!("{}:{}", creds.ufrag, remote_ufrag);
    push_attr(&mut attrs, ATTR_USERNAME, username.as_bytes());

    // Cuerpo con la longitud ajustada para el MESSAGE-INTEGRITY (24 bytes).
    let body_len = attrs.len() + 24;
    let mut msg = Vec::with_capacity(20 + body_len);
    msg.extend_from_slice(&(BINDING_REQUEST | 0x0000).to_be_bytes());
    msg.extend_from_slice(&(body_len as u16).to_be_bytes());
    msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(transaction_id);
    msg.extend_from_slice(&attrs);

    // MESSAGE-INTEGRITY = HMAC-SHA1(pwd, mensaje_con_MI_placeholder)
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, remote_pwd.as_bytes());
    let tag = hmac::sign(&key, &msg);
    push_attr(&mut msg, ATTR_MESSAGE_INTEGRITY, tag.as_ref());
    msg
}

fn push_attr(out: &mut Vec<u8>, ty: u16, value: &[u8]) {
    let len = value.len();
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// Extrae el XOR-MAPPED-ADDRESS de una respuesta STUN.
pub fn xor_mapped_address(buf: &[u8]) -> Option<std::net::SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != BINDING_SUCCESS {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let mut off = 20usize;
    let end = (20 + len).min(buf.len());
    while off + 4 <= end {
        let ty = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let alen = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        if off + 4 + alen > buf.len() {
            break;
        }
        if ty == ATTR_XOR_MAPPED_ADDRESS && alen >= 8 {
            let fam = buf[off + 4];
            let port = u16::from_be_bytes([buf[off + 5], buf[off + 6]]) ^ (MAGIC_COOKIE >> 16) as u16;
            if fam == 0x01 {
                let mut ip = [0u8; 4];
                let cookie = MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    ip[i] = buf[off + 7 + i] ^ cookie[i];
                }
                return Some(std::net::SocketAddr::from(([ip[0], ip[1], ip[2], ip[3]], port)));
            }
        }
        off += 4 + ((alen + 3) & !3);
    }
    None
}
