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

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};

use crate::hpack::{Decoder, Header, MAX_HEADER_LIST};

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

/// Largest frame that the server may send: the size of the RFC, as the client
/// does not announce another one.
const MAX_FRAME: usize = 16 * 1024;

/// Largest gRPC message that is accepted, the default of gRPC.
const MAX_MESSAGE: usize = 4 * 1024 * 1024;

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
    /// Streams that received END_STREAM.
    ended: HashSet<u32>,
    /// How many times bytes arrived.
    arrivals: u64,
    /// The flags, the stream and the start of a header block that goes on in
    /// the next frame.
    headers: Option<(u8, u32, Vec<u8>)>,
}

/// The read timeouts in a row after which a quiet server is asked for a sign
/// of life. The next one ends the connection.
const QUIET_READS: u32 = 3;

impl<S: Read + Write> H2Conn<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            decoder: Decoder::new(),
            next_stream_id: 1,
            inbuf: Vec::new(),
            msgbuf: HashMap::new(),
            ended: HashSet::new(),
            arrivals: 0,
            headers: None,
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
        write_data_frames(&mut self.stream, stream_id, true, &framed)?;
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
            write_data_frames(&mut self.stream, stream_id, true, &framed)?;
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
        loop {
            let (ty, flags, _id, payload) = self.read_frame()?;
            match ty {
                FRAME_HEADERS => return self.read_headers(flags, &payload),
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
    }

    /// Sends a gRPC message on an already open stream.
    pub fn send_stream_message(&mut self, stream_id: u32, message: &[u8]) -> Result<(), H2Error> {
        let mut framed = Vec::with_capacity(message.len() + 5);
        framed.push(0);
        framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
        framed.extend_from_slice(message);
        write_data_frames(&mut self.stream, stream_id, false, &framed)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Reads the next gRPC message from a stream that may be quiet for days.
    ///
    /// A server that hangs still acknowledges at the TCP level, so a quiet one
    /// gets a PING, and a read timeout is only an error when nothing comes
    /// back. The connection needs a read timeout for that.
    pub fn recv_message_alive(&mut self, stream_id: u32) -> Result<Option<Vec<u8>>, H2Error> {
        self.recv_message_alive_until(stream_id, || false)
    }

    /// Like `recv_message_alive`, but checks `stopped` between reads and
    /// returns `Interrupted` when it is true.
    pub fn recv_message_alive_until<F: FnMut() -> bool>(
        &mut self,
        stream_id: u32,
        mut stopped: F,
    ) -> Result<Option<Vec<u8>>, H2Error> {
        let mut quiet = 0;
        loop {
            if stopped() {
                return Err(H2Error::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "stopped",
                )));
            }
            let arrivals = self.arrivals;
            let error = match self.recv_message(stream_id) {
                Err(H2Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut => e,
                other => return other,
            };
            if stopped() {
                return Err(H2Error::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "stopped",
                )));
            }
            if self.arrivals != arrivals {
                quiet = 0;
            }
            quiet += 1;
            if quiet > QUIET_READS {
                return Err(H2Error::Io(error));
            }
            if quiet == QUIET_READS {
                write_frame(&mut self.stream, FRAME_PING, 0, 0, &[0; 8])?;
                self.stream.flush()?;
            }
        }
    }

    /// Reads the next gRPC message from a stream. `None` = end of stream.
    pub fn recv_message(&mut self, stream_id: u32) -> Result<Option<Vec<u8>>, H2Error> {
        loop {
            // Is there already a complete message in this stream's buffer?
            if let Some(buf) = self.msgbuf.get_mut(&stream_id) {
                if buf.len() >= 5 {
                    let len =
                        u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                    if len > MAX_MESSAGE {
                        return Err(H2Error::Protocol("the message is too large".into()));
                    }
                    if buf.len() >= 5 + len {
                        let msg: Vec<u8> = buf[5..5 + len].to_vec();
                        buf.drain(..5 + len);
                        if buf.is_empty() {
                            self.msgbuf.remove(&stream_id);
                        }
                        return Ok(Some(msg));
                    }
                }
            }
            if self.ended.remove(&stream_id) {
                self.msgbuf.remove(&stream_id);
                return Ok(None);
            }
            let (ty, flags, id, payload) = self.read_frame()?;
            match ty {
                FRAME_DATA => {
                    let mut data = payload.as_slice();
                    data = strip_padding(data, flags, false)?;
                    if id >= self.next_stream_id {
                        return Err(H2Error::Protocol("data of an unknown stream".into()));
                    }
                    let end = flags & FLAG_END_STREAM != 0;
                    self.msgbuf.entry(id).or_default().extend_from_slice(data);
                    // One message and the start of the next one.
                    let kept: usize = self.msgbuf.values().map(Vec::len).sum();
                    if kept > MAX_MESSAGE + 5 + MAX_FRAME {
                        return Err(H2Error::Protocol("too much data at once".into()));
                    }
                    self.ack_data(id, payload.len(), end)?;
                    if end {
                        if id == stream_id {
                            self.ended.insert(id);
                        } else {
                            self.msgbuf.remove(&id);
                        }
                    }
                }
                FRAME_HEADERS => {
                    // Trailers: if grpc-status != 0 arrives, there is an error.
                    let headers = self.read_headers(flags, &payload)?;
                    if id == stream_id {
                        let value = |name: &str| {
                            headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
                        };
                        if let Some(status) = value("grpc-status").filter(|v| *v != "0") {
                            let text = value("grpc-message").unwrap_or("");
                            return Err(H2Error::Protocol(format!("grpc-status {}: {}", status, text)));
                        }
                        if flags & FLAG_END_STREAM != 0 {
                            self.ended.insert(id);
                        }
                    } else if flags & FLAG_END_STREAM != 0 {
                        self.msgbuf.remove(&id);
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
                    if id == stream_id || id == 0 {
                        return Err(H2Error::Protocol("RST_STREAM".into()));
                    }
                    self.msgbuf.remove(&id);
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
        let mut first = true;

        loop {
            let (ty, flags, id, payload) = self.read_frame()?;
            // Frames of another stream are not the answer to this call: a
            // stream that was cancelled still has frames in flight, and the
            // connection is reused instead of opened again.  SETTINGS, PING and
            // GOAWAY belong to the connection and are handled below.
            if id != stream_id
                && matches!(ty, FRAME_HEADERS | FRAME_DATA | FRAME_RST_STREAM)
            {
                // A late frame of a stream that was cancelled: its own window
                // went away with the stream, but the connection-level window
                // still has to be replenished or the whole connection stalls.
                if ty == FRAME_DATA {
                    self.ack_data(id, payload.len(), true)?;
                }
                // The headers fill the table that all the streams share.
                if ty == FRAME_HEADERS {
                    self.read_headers(flags, &payload)?;
                }
                continue;
            }
            match ty {
                FRAME_HEADERS => {
                    let decoded = self.read_headers(flags, &payload)?;
                    if first {
                        headers = decoded;
                        first = false;
                    } else {
                        trailers = decoded;
                    }
                    if flags & FLAG_END_STREAM != 0 {
                        break;
                    }
                }
                FRAME_DATA => {
                    let mut data = payload.as_slice();
                    data = strip_padding(data, flags, false)?;
                    if body.len() + data.len() > MAX_MESSAGE + 5 {
                        return Err(H2Error::Protocol("the answer is too large".into()));
                    }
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

    /// Decodes the payload of HEADERS.
    fn read_headers(&mut self, flags: u8, payload: &[u8]) -> Result<Vec<Header>, H2Error> {
        let block = strip_padding(payload, flags, true)?;
        self.decoder.decode(block).map_err(H2Error::Protocol)
    }

    /// Reads a frame. The one of HEADERS has the whole header block, which may
    /// go on in CONTINUATION frames.
    ///
    /// After a read that times out the next call goes on with the same block.
    fn read_frame(&mut self) -> Result<(u8, u8, u32, Vec<u8>), H2Error> {
        loop {
            let (ty, flags, id, payload) = self.read_one_frame()?;
            let Some((first, stream, mut block)) = self.headers.take() else {
                if ty != FRAME_HEADERS || flags & FLAG_END_HEADERS != 0 {
                    return Ok((ty, flags, id, payload));
                }
                // The padding is the one of the first frame only.
                let block = strip_padding(&payload, flags, true)?.to_vec();
                self.headers = Some((flags & FLAG_END_STREAM, id, block));
                continue;
            };
            if ty != FRAME_CONTINUATION || id != stream {
                return Err(H2Error::Protocol("header block without an end".into()));
            }
            block.extend_from_slice(&payload);
            if block.len() > MAX_HEADER_LIST {
                return Err(H2Error::Protocol("the headers are too long".into()));
            }
            if flags & FLAG_END_HEADERS != 0 {
                return Ok((FRAME_HEADERS, first | FLAG_END_HEADERS, id, block));
            }
            self.headers = Some((first, id, block));
        }
    }

    /// Reads a complete frame.
    fn read_one_frame(&mut self) -> Result<(u8, u8, u32, Vec<u8>), H2Error> {
        while self.inbuf.len() < 9 {
            self.fill()?;
        }
        let hdr = &self.inbuf[..9];
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | hdr[2] as usize;
        if len > MAX_FRAME {
            return Err(H2Error::Protocol("the frame is too large".into()));
        }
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
        self.arrivals += 1;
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
    body[5..].get(..len)
}

/// Writes a gRPC payload in DATA frames no larger than `MAX_FRAME`.
fn write_data_frames<S: Write>(
    stream: &mut S,
    stream_id: u32,
    end_stream: bool,
    payload: &[u8],
) -> io::Result<()> {
    let mut offset = 0;
    loop {
        let end = offset + MAX_FRAME >= payload.len();
        let chunk = &payload[offset..payload.len().min(offset + MAX_FRAME)];
        let flags = if end_stream && end { FLAG_END_STREAM } else { 0 };
        write_frame(stream, FRAME_DATA, flags, stream_id, chunk)?;
        if end {
            return Ok(());
        }
        offset += chunk.len();
    }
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

    /// A server whose answer is known before the question.
    struct Wire(io::Cursor<Vec<u8>>);

    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Wire {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The frames on the stream 1, as the server sends them.
    fn server(frames: &[(u8, u8, &[u8])]) -> H2Conn<Wire> {
        let mut out = Vec::new();
        for (ty, flags, payload) in frames {
            write_frame(&mut out, *ty, *flags, 1, payload).unwrap();
        }
        H2Conn::new(Wire(io::Cursor::new(out)))
    }

    fn call(conn: &mut H2Conn<Wire>) -> Result<Response, H2Error> {
        conn.call("/p", "a", &[], &[])
    }

    fn header(value_len: usize) -> Vec<u8> {
        let mut block = Vec::new();
        encode_headers(&[("a", vec![b'x'; value_len])], &mut block);
        block
    }

    #[test]
    fn headers_in_several_frames_are_joined() {
        let block = header(20_000);
        let (a, b) = block.split_at(10_000);
        let mut conn = server(&[
            (FRAME_HEADERS, FLAG_END_STREAM, a),
            (FRAME_CONTINUATION, FLAG_END_HEADERS, b),
        ]);
        let resp = call(&mut conn).unwrap();
        assert_eq!(resp.header("a").map(str::len), Some(20_000));
    }

    /// A socket that times out once, before the rest arrives.
    struct Slow(Wire, usize);

    impl Read for Slow {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.1 == 0 {
                self.1 = usize::MAX;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = buf.len().min(self.1);
            let n = self.0.read(&mut buf[..n])?;
            self.1 -= n;
            Ok(n)
        }
    }

    impl Write for Slow {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn headers_go_on_after_a_timeout() {
        let block = header(100);
        let (a, b) = block.split_at(50);
        let mut out = Vec::new();
        write_frame(&mut out, FRAME_HEADERS, FLAG_END_STREAM, 1, a).unwrap();
        let first = out.len();
        write_frame(&mut out, FRAME_CONTINUATION, FLAG_END_HEADERS, 1, b).unwrap();
        let mut conn = H2Conn::new(Slow(Wire(io::Cursor::new(out)), first));
        assert!(matches!(conn.read_response_headers(1), Err(H2Error::Io(_))));
        let headers = conn.read_response_headers(1).unwrap();
        assert_eq!(headers[0].1.len(), 100);
    }

    #[test]
    fn headers_without_an_end_are_refused() {
        let block = header(4 * MAX_HEADER_LIST);
        let mut frames: Vec<(u8, u8, &[u8])> = vec![(FRAME_HEADERS, FLAG_END_STREAM, &block[..0])];
        for part in block.chunks(MAX_FRAME) {
            frames.push((FRAME_CONTINUATION, 0, part));
        }
        assert!(matches!(call(&mut server(&frames)), Err(H2Error::Protocol(_))));
    }

    #[test]
    fn an_answer_that_is_too_large_is_refused() {
        let part = vec![0u8; MAX_FRAME];
        let mut frames: Vec<(u8, u8, &[u8])> =
            vec![(FRAME_DATA, 0, &part[..]); MAX_MESSAGE / MAX_FRAME + 1];
        frames.push((FRAME_DATA, FLAG_END_STREAM, &[]));
        assert!(matches!(call(&mut server(&frames)), Err(H2Error::Protocol(_))));
    }

    #[test]
    fn a_message_that_is_too_large_is_refused() {
        let mut conn = server(&[(FRAME_DATA, 0, &[0, 0xff, 0xff, 0xff, 0xfc])]);
        conn.next_stream_id = 3;
        assert!(matches!(conn.recv_message(1), Err(H2Error::Protocol(_))));
        assert!(first_message(&[0, 0xff, 0xff, 0xff, 0xfc, 0]).is_none());
    }

    #[test]
    fn a_frame_that_is_too_large_is_refused() {
        let mut conn = server(&[(FRAME_DATA, 0, &[0; MAX_FRAME + 1])]);
        assert!(matches!(conn.read_frame(), Err(H2Error::Protocol(_))));
    }

    #[test]
    fn padding_is_stripped_from_a_frame() {
        // Pad length 2, two bytes of content, two bytes of padding.
        let data = [2u8, b'a', b'b', 0, 0];
        assert_eq!(strip_padding(&data, FLAG_PADDED, false).unwrap(), b"ab");
    }

    /// A server that says nothing by itself. It answers `answers` PINGs.
    struct Quiet {
        answers: usize,
        pings: usize,
        reply: Vec<u8>,
    }

    impl Read for Quiet {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.reply.is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let n = self.reply.len();
            buf[..n].copy_from_slice(&self.reply);
            self.reply.clear();
            Ok(n)
        }
    }

    impl Write for Quiet {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.pings += 1;
            if self.pings <= self.answers {
                write_frame(&mut self.reply, FRAME_PING, FLAG_ACK, 0, &[0; 8])?;
            }
            Ok(())
        }
    }

    #[test]
    fn a_message_in_the_final_data_frame_is_not_lost() {
        let payload = [0u8, 0, 0, 0, 3, b'a', b'b', b'c'];
        let mut conn = server(&[(FRAME_DATA, FLAG_END_STREAM, &payload)]);
        conn.next_stream_id = 3;
        assert_eq!(conn.recv_message(1).unwrap(), Some(b"abc".to_vec()));
        assert_eq!(conn.recv_message(1).unwrap(), None);
    }

    #[test]
    fn data_of_another_stream_does_not_end_the_call() {
        let mut out = Vec::new();
        write_frame(&mut out, FRAME_DATA, FLAG_END_STREAM, 1, &[]).unwrap();
        write_frame(&mut out, FRAME_DATA, FLAG_END_STREAM, 3, &[0, 0, 0, 0, 1, b'x']).unwrap();
        let mut conn = H2Conn::new(Wire(io::Cursor::new(out)));
        conn.next_stream_id = 5;
        assert_eq!(conn.recv_message(3).unwrap(), Some(b"x".to_vec()));
        assert_eq!(conn.recv_message(3).unwrap(), None);
    }

    #[test]
    fn the_text_of_a_refusal_is_in_the_error() {
        let mut block = Vec::new();
        encode_headers(&[("grpc-status", b"7".to_vec()), ("grpc-message", b"no".to_vec())], &mut block);
        let mut out = Vec::new();
        write_frame(&mut out, FRAME_HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, 1, &block).unwrap();
        write_frame(&mut out, FRAME_DATA, FLAG_END_STREAM, 3, &[0, 0, 0, 0, 1, b'x']).unwrap();
        write_frame(&mut out, FRAME_HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, 5, &block).unwrap();
        let mut conn = H2Conn::new(Wire(io::Cursor::new(out)));
        conn.next_stream_id = 7;
        assert_eq!(conn.recv_message(3).unwrap(), Some(b"x".to_vec()));
        let error = conn.recv_message(5).unwrap_err().to_string();
        assert!(error.contains("grpc-status 7: no"), "{}", error);
    }

    #[test]
    fn a_stopped_reader_gives_up_while_quiet() {
        let mut conn = H2Conn::new(Quiet {
            answers: 0,
            pings: 0,
            reply: Vec::new(),
        });
        assert!(matches!(
            conn.recv_message_alive_until(1, || true),
            Err(H2Error::Io(e)) if e.kind() == io::ErrorKind::Interrupted
        ));
    }

    #[test]
    fn a_big_message_is_split_into_frames() {
        let mut out = Vec::new();
        write_data_frames(&mut out, 1, true, &vec![0u8; MAX_FRAME + 10]).unwrap();
        let mut offset = 0;
        let mut frames = 0;
        while offset < out.len() {
            let len = u32::from_be_bytes([
                0,
                out[offset],
                out[offset + 1],
                out[offset + 2],
            ]) as usize;
            assert!(len <= MAX_FRAME);
            let flags = out[offset + 4];
            frames += 1;
            offset += 9 + len;
            if offset < out.len() {
                assert_eq!(flags & FLAG_END_STREAM, 0);
            } else {
                assert_ne!(flags & FLAG_END_STREAM, 0);
            }
        }
        assert_eq!(frames, 2);
    }

    /// A quiet server is kept as long as it answers the PINGs.
    #[test]
    fn a_server_that_does_not_answer_a_ping_is_given_up() {
        for answers in [0, 5] {
            let mut conn = H2Conn::new(Quiet {
                answers,
                pings: 0,
                reply: Vec::new(),
            });
            assert!(matches!(
                conn.recv_message_alive(1),
                Err(H2Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut
            ));
            assert_eq!(conn.stream.pings, answers + 1);
        }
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