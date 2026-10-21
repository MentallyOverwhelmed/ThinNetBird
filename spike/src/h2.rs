//! HTTP/2 mínimo + framing gRPC, escritos a mano.
//!
//! gRPC sobre HTTP/2 se reduce a:
//!   - `POST /<paquete>.<Servicio>/<Método>` con `content-type: application/grpc`
//!   - cada mensaje: 1 byte de flags + 4 bytes de longitud (big endian)
//!   - `grpc-status` / `grpc-message` en los trailers
//!
//! La parte cara de HTTP/2 es HPACK. Aquí se usa sólo la tabla estática y
//! codificación "literal sin indexar" (nunca se indexa dinámicamente), que es
//! legal en HTTP/2 y suficiente para un cliente que envía las mismas cabeceras
//! siempre.

pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_RST_STREAM: u8 = 0x3;

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;

/// Cabecera HTTP/2 (nombre, valor) con su codificación HPACK.
pub struct Header {
    pub name: &'static str,
    pub value: Vec<u8>,
}

pub fn encode_headers(headers: &[Header], out: &mut Vec<u8>) {
    for h in headers {
        // Literal Header Field without Indexing - New Name (0x00)
        out.push(0x00);
        out.push(h.name.len() as u8);
        out.extend_from_slice(h.name.as_bytes());
        out.push(h.value.len() as u8);
        out.extend_from_slice(&h.value);
    }
}

pub fn encode_frame(ty: u8, flags: u8, stream_id: u32, payload: &[u8], out: &mut Vec<u8>) {
    let len = payload.len();
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(ty);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Prefijo de 5 bytes de un mensaje gRPC.
pub fn grpc_frame(msg: &[u8], out: &mut Vec<u8>) {
    out.push(0); // sin compresión
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
}

/// Lee un mensaje gRPC de un buffer, devuelve (mensaje, resto).
pub fn grpc_unframe(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() < 5 {
        return None;
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if buf.len() < 5 + len {
        return None;
    }
    Some((&buf[5..5 + len], &buf[5 + len..]))
}

/// Petición gRPC completa: headers + cuerpo en un stream nuevo.
pub fn grpc_request(
    stream_id: u32,
    service_method: &str,
    message: &[u8],
    out: &mut Vec<u8>,
) {
    let path = format!("/{service_method}");
    let mut hdrs = Vec::new();
    hdrs.push(Header {
        name: ":method",
        value: b"POST".to_vec(),
    });
    hdrs.push(Header {
        name: ":scheme",
        value: b"https".to_vec(),
    });
    hdrs.push(Header {
        name: ":path",
        value: path.into_bytes(),
    });
    hdrs.push(Header {
        name: ":authority",
        value: b"api.netbird.io".to_vec(),
    });
    hdrs.push(Header {
        name: "content-type",
        value: b"application/grpc+proto".to_vec(),
    });
    hdrs.push(Header {
        name: "te",
        value: b"trailers".to_vec(),
    });
    hdrs.push(Header {
        name: "user-agent",
        value: b"thinnetbird/0.1".to_vec(),
    });

    let mut hbuf = Vec::new();
    encode_headers(&hdrs, &mut hbuf);
    encode_frame(FRAME_HEADERS, FLAG_END_HEADERS, stream_id, &hbuf, out);

    let mut body = Vec::new();
    grpc_frame(message, &mut body);
    encode_frame(FRAME_DATA, 0, stream_id, &body, out);
}

/// SETTINGS vacío (la configuración real iría aquí).
pub fn settings(out: &mut Vec<u8>) {
    encode_frame(FRAME_SETTINGS, 0, 0, &[], out);
}

/// Decodifica una cabecera HPACK "literal sin indexar" (lo que emitimos nosotros
/// y lo que aceptamos de un servidor propio). Suficiente para leer `grpc-status`.
pub fn decode_headers(buf: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        let b = buf[i];
        if b & 0x80 != 0 {
            // indexed header field: no lo decodificamos (no lo usamos).
            break;
        }
        i += 1;
        if i >= buf.len() {
            break;
        }
        // nombre
        let (name, ni) = match hpack_read_str(buf, i) {
            Some(v) => v,
            None => break,
        };
        i = ni;
        let (value, vi) = match hpack_read_str(buf, i) {
            Some(v) => v,
            None => break,
        };
        i = vi;
        out.push((name, value));
    }
    out
}

fn hpack_read_str(buf: &[u8], mut i: usize) -> Option<(String, usize)> {
    if i >= buf.len() {
        return None;
    }
    let huff = buf[i] & 0x80 != 0;
    let mut len = (buf[i] & 0x7f) as usize;
    i += 1;
    if len == 0x7f {
        // longitud extendida
        let mut shift = 0;
        loop {
            if i >= buf.len() {
                return None;
            }
            len |= ((buf[i] & 0x7f) as usize) << shift;
            shift += 7;
            let more = buf[i] & 0x80 != 0;
            i += 1;
            if !more {
                break;
            }
        }
    }
    if i + len > buf.len() {
        return None;
    }
    let raw = &buf[i..i + len];
    i += len;
    if huff {
        // No se decodifica huffman: no lo usamos en el servidor.
        return None;
    }
    Some((String::from_utf8_lossy(raw).into_owned(), i))
}
