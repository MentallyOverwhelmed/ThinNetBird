//! Minimal HTTP/2 client for gRPC.
//!
//! Implements just what gRPC needs over TLS:
//!   * client preface + SETTINGS
//!   * HEADERS (+ CONTINUATION) with HPACK
//!   * DATA with the gRPC message
//!   * trailers with `grpc-status`
//!
//! No complex multiplexing: one connection, one stream per request, but
//! stream ids grow and the server may keep a stream open
//! (Sync is server-streaming).

use std::collections::HashMap;
use std::io::{self, Read, Write};

use crate::hpack::Decoder;

pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

pub const FLAG_ACK: u8 = 0x1;
pub const FLAG_END_STREAM: u8 = 0x1;
pub const FLAG_END_HEADERS: u8 = 0x4;
pub const FLAG_PADDED: u8 = 0x8;
pub const FLAG_PRIORITY: u8 = 0x20;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Protocol error.
#[derive(Debug)]
pub enum H2Error {
    Io(io::Error),
    Protocol(String),
}

impl From<io::Error> for H2Error {
    fn from(e: io::Error) -> Self {
        H2Error::Io(e)
    }
}

impl std::fmt::Display for H2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            H2Error::Io(e) => write!(f, "io: {}", e),
            H2Error::Protocol(m) => write!(f, "http2: {}", m),
        }
    }
}

/// Complete response of a stream (unary).
pub struct Response {
    pub headers: Vec<(String, String)>,
    pub trailers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .chain(self.trailers.iter())
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// HTTP/2 connection over a TLS stream.
pub struct H2Conn<S: Read + Write> {
    stream: S,
    decoder: Decoder,
    next_stream_id: u32,
    /// Bytes read from the socket not yet consumed by a frame.
    inbuf: Vec<u8>,
    /// In-progress gRPC message buffer, one per stream: streams of a
    /// connection are multiplexed and their data must not be mixed.
    msgbuf: HashMap<u32, Vec<u8>>,
}

impl<S: Read + Write> H2Conn<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            decoder: Decoder::new(),
            next_stream_id: 1,
            inbuf: Vec::new(),
            msgbuf: HashMap::new(),
        }
    }

    /// Writes the preface and initial SETTINGS.
    pub fn start(mut self) -> io::Result<Self> {
        self.stream.write_all(PREFACE)?;
        write_frame(&mut self.stream, FRAME_SETTINGS, 0, 0, &[])?;
        // High MAX_CONCURRENT_STREAMS: we don't multiplex, but the server
        // might limit it to 1 and that must not block us.
        let mut payload = Vec::new();
        payload.extend_from_slice(&3u16.to_be_bytes());
        payload.extend_from_slice(&1000u32.to_be_bytes());
        write_frame(&mut self.stream, FRAME_SETTINGS, 0, 0, &payload)?;
        self.stream.flush()?;
        Ok(self)
    }

    /// Sends a gRPC message (unary) and returns the complete response.
    pub fn call(
        &mut self,
        path: &str,
        authority: &str,
        extra_headers: &[(String, String)],
        message: &[u8],
    ) -> Result<Response, H2Error> {
        let stream_id = self.next_stream_id;
        self.next_stream_id += 2;

        let mut headers: Vec<(&str, Vec<u8>)> = vec![
            (":method", b"POST".to_vec()),
            (":scheme", b"https".to_vec()),
            (":path", path.as_bytes().to_vec()),
            (":authority", authority.as_bytes().to_vec()),
            ("content-type", b"application/grpc+proto".to_vec()),
            ("te", b"trailers".to_vec()),
            ("user-agent", b"thinnetbird/0.1".to_vec()),
        ];
        for (n, v) in extra_headers {
            headers.push((n.as_str(), v.clone().into_bytes()));
        }

        let mut block = Vec::new();
        encode_headers(&headers, &mut block);
        write_frame(
            &mut self.stream,
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            stream_id,
            &block,
        )?;

        let mut framed = Vec::with_capacity(message.len() + 5);
        framed.push(0); // no compression
        framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
        framed.extend_from_slice(message);
        write_frame(
            &mut self.stream,
            FRAME_DATA,
            FLAG_END_STREAM,
            stream_id,
            &framed,
        )?;
        self.stream.flush()?;

        self.read_until_end(stream_id)
    }

    /// Opens a stream. When `message` is empty the stream is left open (no
    /// DATA frame and no END_STREAM), which is what a bidirectional stream
    /// needs: sending an empty DATA with END_STREAM would close it.
    pub fn open_stream(
        &mut self,
        path: &str,
        authority: &str,
        extra_headers: &[(String, String)],
        message: &[u8],
    ) -> Result<u32, H2Error> {
        let stream_id = self.next_stream_id;
        self.next_stream_id += 2;

        let mut headers: Vec<(&str, Vec<u8>)> = vec![
            (":method", b"POST".to_vec()),
            (":scheme", b"https".to_vec()),
            (":path", path.as_bytes().to_vec()),
            (":authority", authority.as_bytes().to_vec()),
            ("content-type", b"application/grpc+proto".to_vec()),
            ("te", b"trailers".to_vec()),
            ("user-agent", b"thinnetbird/0.1".to_vec()),
        ];
        for (n, v) in extra_headers {
            headers.push((n.as_str(), v.clone().into_bytes()));
        }

        let mut block = Vec::new();
        encode_headers(&headers, &mut block);
        write_frame(
            &mut self.stream,
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            stream_id,
            &block,
        )?;
        if !message.is_empty() {
            let mut framed = Vec::with_capacity(message.len() + 5);
            framed.push(0);
            framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
            framed.extend_from_slice(message);
            write_frame(
                &mut self.stream,
                FRAME_DATA,
                FLAG_END_STREAM,
                stream_id,
                &framed,
            )?;
        }
        self.stream.flush()?;
        Ok(stream_id)
    }

    /// The stream of the call that was just made.
    pub fn last_stream_id(&self) -> u32 {
        self.next_stream_id.saturating_sub(2)
    }

    /// Cancels a stream.
    ///
    /// A call that timed out is over as far as the caller is concerned, but the
    /// server does not know it: without the reset it keeps the stream open and
    /// the answer arrives later, on a stream nobody reads.  The connection
    /// stays usable, which is the point: opening another one costs a TLS
    /// handshake on a 666 MHz core.
    pub fn reset_stream(&mut self, stream_id: u32) -> io::Result<()> {
        // CANCEL (0x8) of the error codes of HTTP/2.
        write_frame(
            &mut self.stream,
            FRAME_RST_STREAM,
            0,
            stream_id,
            &8u32.to_be_bytes(),
        )?;
        self.stream.flush()
    }

    /// Replenishes the flow-control windows for `len` bytes received on a
    /// stream.
    ///
    /// HTTP/2 flow control is per connection *and* per stream, and the
    /// connection-level window alone is not enough: the stream window is
    /// independent, so a stream whose window is never replenished starves
    /// after the initial 64 KiB and the server can no longer send on it,
    /// although the connection stays healthy and answers PINGs. That is a
    /// silent stall of exactly the kind the receive watchdog of the signal
    /// client exists to notice.
    ///
    /// `end_stream` marks a stream that just closed: a WINDOW_UPDATE on a
    /// closed stream is not useful and is left out.
    fn ack_data(&mut self, stream_id: u32, len: usize, end_stream: bool) -> Result<(), H2Error> {
        if len == 0 {
            return Ok(());
        }
        let inc = (len as u32).to_be_bytes();
        write_frame(&mut self.stream, FRAME_WINDOW_UPDATE, 0, 0, &inc)?;
        if !end_stream {
            write_frame(&mut self.stream, FRAME_WINDOW_UPDATE, 0, stream_id, &inc)?;
        }
        self.stream.flush()?;
        Ok(())
    }

    /// Reads the response headers of an open stream (without consuming the
    /// rest of the stream). Used for the signal server registration.
    pub fn read_response_headers(&mut self, _stream_id: u32) -> Result<Vec<(String, String)>, H2Error> {
        let mut headers = Vec::new();
        let mut block: Vec<u8> = Vec::new();
        loop {
            let (ty, flags, _id, payload) = self.read_frame()?;
            match ty {
                FRAME_HEADERS | FRAME_CONTINUATION => {
                    let mut data = payload.as_slice();
                    if ty == FRAME_HEADERS {
                        data = strip_padding(data, flags, true)?;
                    }
                    block.extend_from_slice(data);
                    if flags & FLAG_END_HEADERS != 0 {
                        headers = self
                            .decoder
                            .decode(&block)
                            .map_err(H2Error::Protocol)?;
                        block.clear();
                        return Ok(headers);
                    }
                    if flags & FLAG_END_STREAM != 0 {
                        return Ok(headers);
                    }
                }
                FRAME_SETTINGS => {
                    if flags & FLAG_ACK == 0 {
                        write_frame(&mut self.stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                        self.stream.flush()?;
                    }
                }
                FRAME_PING => {
                    if flags & FLAG_ACK == 0 {
                        write_frame(&mut self.stream, FRAME_PING, FLAG_ACK, 0, &payload)?;
                        self.stream.flush()?;
                    }
                }
                _ => {}
            }
        }
        #[allow(unreachable_code)]
        {
            Ok(headers)
        }
    }

    /// Sends a gRPC message on an already open stream.
    pub fn send_stream_message(&mut self, stream_id: u32, message: &[u8]) -> Result<(), H2Error> {
        let mut framed = Vec::with_capacity(message.len() + 5);
        framed.push(0);
        framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
        framed.extend_from_slice(message);
        write_frame(&mut self.stream, FRAME_DATA, 0, stream_id, &framed)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Reads the next gRPC message from a stream. `None` = end of stream.
    pub fn recv_message(&mut self, stream_id: u32) -> Result<Option<Vec<u8>>, H2Error> {
        loop {
            // Is there already a complete message in this stream's buffer?
            if let Some(buf) = self.msgbuf.get_mut(&stream_id) {
                if buf.len() >= 5 {
                    let len =
                        u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                    if buf.len() >= 5 + len {
                        let msg: Vec<u8> = buf[5..5 + len].to_vec();
                        buf.drain(..5 + len);
                        return Ok(Some(msg));
                    }
                }
            }
            let (ty, flags, id, payload) = self.read_frame()?;
            match ty {
                FRAME_DATA => {
                    let mut data = payload.as_slice();
                    data = strip_padding(data, flags, false)?;
                    self.msgbuf.entry(id).or_default().extend_from_slice(data);
                    self.ack_data(id, payload.len(), flags & FLAG_END_STREAM != 0)?;
                    if flags & FLAG_END_STREAM != 0 {
                        // A closed stream must not keep its buffer: nothing reads
                        // it again and this map has no other cleanup.
                        self.msgbuf.remove(&id);
                        return Ok(None);
                    }
                }
                FRAME_HEADERS | FRAME_CONTINUATION => {
                    // Trailers: if grpc-status != 0 arrives, there is an error.
                    let mut block = payload.as_slice();
                    if ty == FRAME_HEADERS {
                        block = strip_padding(block, flags, true)?;
                    }
                    if flags & FLAG_END_HEADERS != 0 {
                        if let Ok(h) = self.decoder.decode(block) {
                            for (n, v) in h {
                                if n.eq_ignore_ascii_case("grpc-status") && v != "0" {
                                    return Err(H2Error::Protocol(format!(
                                        "grpc-status {}",
                                        v
                                    )));
                                }
                            }
                        }
                    }
                    if flags & FLAG_END_STREAM != 0 {
                        return Ok(None);
                    }
                }
                FRAME_SETTINGS => {
                    if flags & FLAG_ACK == 0 {
                        write_frame(&mut self.stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                        self.stream.flush()?;
                    }
                }
                FRAME_PING => {
                    if flags & FLAG_ACK == 0 {
                        write_frame(&mut self.stream, FRAME_PING, FLAG_ACK, 0, &payload)?;
                        self.stream.flush()?;
                    }
                }
                FRAME_GOAWAY => {
                    return Err(H2Error::Protocol("GOAWAY from the server".into()));
                }
                FRAME_RST_STREAM => {
                    return Err(H2Error::Protocol("RST_STREAM".into()));
                }
                _ => {}
            }
        }
    }

    /// Reads until the end of the stream (unary response).
    fn read_until_end(&mut self, stream_id: u32) -> Result<Response, H2Error> {
        let mut headers = Vec::new();
        let mut trailers = Vec::new();
        let mut body = Vec::new();
        let mut block: Vec<u8> = Vec::new();
        let mut first = true;

        loop {
            let (ty, flags, id, payload) = self.read_frame()?;
            // Frames of another stream are not the answer to this call: a
            // stream that was cancelled still has frames in flight, and the
            // connection is reused instead of opened again.  SETTINGS, PING and
            // GOAWAY belong to the connection and are handled below.
            if id != stream_id
                && matches!(
                    ty,
                    FRAME_HEADERS | FRAME_CONTINUATION | FRAME_DATA | FRAME_RST_STREAM
                )
            {
                // A late frame of a stream that was cancelled: its own window
                // went away with the stream, but the connection-level window
                // still has to be replenished or the whole connection stalls.
                if ty == FRAME_DATA {
                    self.ack_data(id, payload.len(), true)?;
                }
                continue;
            }
            match ty {
                FRAME_HEADERS | FRAME_CONTINUATION => {
                    let mut data = payload.as_slice();
                    if ty == FRAME_HEADERS {
                        data = strip_padding(data, flags, true)?;
                    }
                    block.extend_from_slice(data);
                    if flags & FLAG_END_HEADERS != 0 {
                        let decoded = self
                            .decoder
                            .decode(&block)
                            .map_err(H2Error::Protocol)?;
                        block.clear();
                        if first {
                            headers = decoded;
                            first = false;
                        } else {
                            trailers = decoded;
                        }
                    }
                    if flags & FLAG_END_STREAM != 0 {
                        break;
                    }
                }
                FRAME_DATA => {
                    let mut data = payload.as_slice();
                    data = strip_padding(data, flags, false)?;
                    body.extend_from_slice(data);
                    self.ack_data(stream_id, payload.len(), flags & FLAG_END_STREAM != 0)?;
                    if flags & FLAG_END_STREAM != 0 {
                        break;
                    }
                }
                FRAME_SETTINGS => {
                    if flags & FLAG_ACK == 0 {
                        write_frame(&mut self.stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                        self.stream.flush()?;
                    }
                }
                FRAME_PING => {
                    if flags & FLAG_ACK == 0 {
                        write_frame(&mut self.stream, FRAME_PING, FLAG_ACK, 0, &payload)?;
                        self.stream.flush()?;
                    }
                }
                FRAME_GOAWAY => {
                    return Err(H2Error::Protocol("GOAWAY from the server".into()));
                }
                FRAME_RST_STREAM => {
                    return Err(H2Error::Protocol("RST_STREAM".into()));
                }
                _ => {}
            }
        }
        if crate::debug::on("H2") {
            eprintln!("h2 status: {}", resp_headers_debug(&headers, &trailers).join(", "));
            eprintln!(
                "h2 body ({} bytes): {}",
                body.len(),
                body.iter().map(|b| format!("{:02x}", b)).collect::<String>()
            );
        }
        let _ = stream_id;
        Ok(Response {
            headers,
            trailers,
            body,
        })
    }

    /// Reads a complete frame.
    fn read_frame(&mut self) -> Result<(u8, u8, u32, Vec<u8>), H2Error> {
        while self.inbuf.len() < 9 {
            self.fill()?;
        }
        let hdr = &self.inbuf[..9];
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | hdr[2] as usize;
        while self.inbuf.len() < 9 + len {
            self.fill()?;
        }
        let ty = self.inbuf[3];
        let flags = self.inbuf[4];
        let id = u32::from_be_bytes([
            self.inbuf[5] & 0x7f,
            self.inbuf[6],
            self.inbuf[7],
            self.inbuf[8],
        ]);
        let payload = self.inbuf[9..9 + len].to_vec();
        self.inbuf.drain(..9 + len);
        Ok((ty, flags, id, payload))
    }

    fn fill(&mut self) -> io::Result<()> {
        let mut tmp = [0u8; 4096];
        let n = match self.stream.read(&mut tmp) {
            Ok(n) => n,
            // The socket of the caller has a read timeout: nothing arrived in
            // time.  It is not the end of the connection, and it is not a
            // reason to throw the session away either, so it is reported as
            // what it is and the caller cancels the stream.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the server did not answer in time",
                ))
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "end of connection",
            ));
        }
        self.inbuf.extend_from_slice(&tmp[..n]);
        Ok(())
    }
}

/// Removes the padding and the priority fields of a frame the server sent.
///
/// The flags and the payload come from the server, which is not trusted: a
/// pad length that does not fit in the payload, or a priority flag on a
/// payload shorter than its five bytes, is a protocol error, never a panic.
fn strip_padding(data: &[u8], flags: u8, priority: bool) -> Result<&[u8], H2Error> {
    let mut data = data;
    if flags & FLAG_PADDED != 0 {
        let pad = match data.first() {
            Some(&pad) => pad as usize,
            None => return Err(H2Error::Protocol("padded frame without a payload".into())),
        };
        if pad + 1 > data.len() {
            return Err(H2Error::Protocol("padding longer than the frame".into()));
        }
        data = &data[1..data.len() - pad];
    }
    if priority && flags & FLAG_PRIORITY != 0 {
        if data.len() < 5 {
            return Err(H2Error::Protocol("priority field shorter than 5 bytes".into()));
        }
        data = &data[5..];
    }
    Ok(data)
}

fn write_frame<W: Write>(
    w: &mut W,
    ty: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> io::Result<()> {
    let mut hdr = [0u8; 9];
    let len = payload.len();
    hdr[0] = (len >> 16) as u8;
    hdr[1] = (len >> 8) as u8;
    hdr[2] = len as u8;
    hdr[3] = ty;
    hdr[4] = flags;
    hdr[5..9].copy_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    w.write_all(&hdr)?;
    w.write_all(payload)?;
    Ok(())
}

/// Header dump for debugging.
fn resp_headers_debug(h: &[(String, String)], t: &[(String, String)]) -> Vec<String> {
    let mut v: Vec<String> = h.iter().map(|(n, val)| format!("{}: {}", n, val)).collect();
    for (n, val) in t {
        v.push(format!("[trailer] {}: {}", n, val));
    }
    v
}

/// Encodes HPACK headers as "literal without indexing" (0x00).
fn encode_headers(headers: &[(&str, Vec<u8>)], out: &mut Vec<u8>) {
    for (name, value) in headers {
        out.push(0x00);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        write_int(value.len() as u64, 7, out);
        out.extend_from_slice(value);
    }
}

/// HPACK integer with N-bit prefix.
fn write_int(mut value: u64, prefix: u32, out: &mut Vec<u8>) {
    let mask = (1u64 << prefix) - 1;
    if value < mask {
        out.push(value as u8);
        return;
    }
    out.push(mask as u8);
    value -= mask;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Checks the `grpc-status` of a response.
pub fn grpc_status(resp: &Response) -> Result<(), String> {
    let status = resp
        .header("grpc-status")
        .ok_or_else(|| "response without grpc-status".to_string())?;
    let code: i32 = status
        .parse()
        .map_err(|_| format!("invalid grpc-status: {}", status))?;
    if code == 0 {
        return Ok(());
    }
    let msg = resp.header("grpc-message").unwrap_or("");
    Err(format!("grpc-status {}: {}", code, msg))
}

/// Extracts the first gRPC message from the response body.
pub fn first_message(body: &[u8]) -> Option<&[u8]> {
    if body.len() < 5 {
        return None;
    }
    let len = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
    if body.len() < 5 + len {
        return None;
    }
    Some(&body[5..5 + len])
}

/// TLS + HTTP/2 connection to the management server.
pub type MgmtConn = H2Conn<crate::tls::TlsStream>;

impl H2Conn<crate::tls::TlsStream> {
    /// Sets the time a read waits for the server.
    ///
    /// A connection that waits for ever cannot notice that the server is gone
    /// nor check a stop flag, so the reader threads that have to react to both
    /// put a bound on the wait.
    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_is_stripped_from_a_frame() {
        // Pad length 2, two bytes of content, two bytes of padding.
        let data = [2u8, b'a', b'b', 0, 0];
        assert_eq!(strip_padding(&data, FLAG_PADDED, false).unwrap(), b"ab");
    }

    #[test]
    fn empty_padded_frame_is_refused() {
        assert!(strip_padding(&[], FLAG_PADDED, false).is_err());
    }

    #[test]
    fn padding_longer_than_the_frame_is_refused() {
        // Declares five bytes of padding in a two byte payload.
        assert!(strip_padding(&[5u8, 0], FLAG_PADDED, false).is_err());
    }

    #[test]
    fn short_priority_field_is_refused() {
        assert!(strip_padding(&[0u8; 3], FLAG_PRIORITY, true).is_err());
    }
}