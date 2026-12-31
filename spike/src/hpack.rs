//! HPACK (RFC 7541): header block decoder.
//!
//! Fully implemented because the HTTP/2 server encodes with Huffman and uses
//! the dynamic table: without this a response cannot be read.
//!
//! The encoder uses the simplest form allowed by the spec (literal
//! "without indexing", without Huffman), which is legal and sufficient for a
//! client that always sends the same headers.

use crate::hpack_tables::{HUFF_CODE, HUFF_LEN_START, HUFF_ORDER, STATIC_TABLE};
use std::collections::VecDeque;

/// HPACK header.
pub type Header = (String, String);

/// Largest header list that is accepted, counted as RFC 7541 does: a few
/// bytes of a block can name an entry of the table again and again.
pub const MAX_HEADER_LIST: usize = 64 * 1024;

/// HPACK decoder with dynamic table.
pub struct Decoder {
    dynamic: VecDeque<Header>,
    size: usize,
    max_size: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub fn new() -> Self {
        Self {
            dynamic: VecDeque::new(),
            size: 0,
            max_size: 4096,
        }
    }

    /// Decodes a complete header block.
    pub fn decode(&mut self, buf: &[u8]) -> Result<Vec<Header>, String> {
        let mut out: Vec<Header> = Vec::new();
        let mut listed = 0usize;
        let mut i = 0usize;
        while i < buf.len() {
            let known = out.len();
            let b = buf[i];
            if b & 0x80 != 0 {
                // 6.1 Indexed Header Field
                let idx = read_int(buf, &mut i, 7)? as usize;
                let h = self.get(idx)?;
                out.push(h);
            } else if b & 0x40 != 0 {
                // 6.2.1 Literal with Incremental Indexing
                let (name, value) = self.literal(buf, &mut i, 6)?;
                self.insert(name.clone(), value.clone());
                out.push((name, value));
            } else if b & 0x20 != 0 {
                // 6.3 Dynamic Table Size Update
                let size = read_int(buf, &mut i, 5)? as usize;
                if size > 4096 {
                    return Err(format!("dynamic table size update out of range: {}", size));
                }
                self.max_size = size;
                self.evict();
            } else {
                // 6.2.2/6.2.3 Literal without indexing / never indexed
                let (name, value) = self.literal(buf, &mut i, 4)?;
                out.push((name, value));
            }
            for (name, value) in &out[known..] {
                listed += name.len() + value.len() + 32;
            }
            if listed > MAX_HEADER_LIST {
                return Err("HPACK: the header list is too long".into());
            }
        }
        Ok(out)
    }

    /// Literal Header Field: name (indexed or literal) + value.
    fn literal(&self, buf: &[u8], i: &mut usize, prefix: u32) -> Result<Header, String> {
        let idx = read_int(buf, i, prefix)? as usize;
        let name = if idx == 0 {
            let s = read_string(buf, i)?;
            s
        } else {
            self.get(idx)?.0
        };
        let value = read_string(buf, i)?;
        Ok((name, value))
    }

    fn get(&self, idx: usize) -> Result<Header, String> {
        if idx == 0 {
            return Err("invalid HPACK index 0".into());
        }
        if idx <= STATIC_TABLE.len() {
            let (n, v) = STATIC_TABLE[idx - 1];
            return Ok((n.to_string(), v.to_string()));
        }
        let d = idx - STATIC_TABLE.len() - 1;
        self.dynamic
            .get(d)
            .cloned()
            .ok_or_else(|| format!("HPACK index out of range: {}", idx))
    }

    fn insert(&mut self, name: String, value: String) {
        let entry_size = name.len() + value.len() + 32;
        self.dynamic.push_front((name, value));
        self.size += entry_size;
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.max_size {
            match self.dynamic.pop_back() {
                Some((n, v)) => self.size -= n.len() + v.len() + 32,
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }
}

/// Integer with N-bit prefix (RFC 7541, section 5.1).
fn read_int(buf: &[u8], i: &mut usize, prefix: u32) -> Result<u64, String> {
    if *i >= buf.len() {
        return Err("HPACK: truncated integer".into());
    }
    let mask = (1u64 << prefix) - 1;
    let mut value = (buf[*i] as u64) & mask;
    *i += 1;
    if value < mask {
        return Ok(value);
    }
    let mut m = 0u32;
    loop {
        if *i >= buf.len() {
            return Err("HPACK: truncated integer".into());
        }
        let b = buf[*i];
        *i += 1;
        value += ((b & 0x7f) as u64) << m;
        m += 7;
        if b & 0x80 == 0 {
            break;
        }
        if m > 56 {
            return Err("HPACK: integer too large".into());
        }
    }
    Ok(value)
}

/// String literal: 7-bit prefixed length + optional huffman.
fn read_string(buf: &[u8], i: &mut usize) -> Result<String, String> {
    if *i >= buf.len() {
        return Err("HPACK: truncated string".into());
    }
    let huffman = buf[*i] & 0x80 != 0;
    let len = read_int(buf, i, 7)? as usize;
    if len > buf.len() - *i {
        return Err("HPACK: truncated string".into());
    }
    let raw = &buf[*i..*i + len];
    *i += len;
    if huffman {
        huffman_decode(raw)
    } else {
        Ok(String::from_utf8_lossy(raw).into_owned())
    }
}

/// Decodes an HPACK Huffman string.
///
/// HPACK's code is not canonical, so the symbol is looked up by
/// length: for each length, the high bits of the accumulator are compared
/// against the codes of that length (sorted) via binary search.
fn huffman_decode(raw: &[u8]) -> Result<String, String> {
    let mut out = Vec::with_capacity(raw.len() * 2);
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    for &byte in raw {
        acc = (acc << 8) | byte as u64;
        nbits += 8;
        while nbits >= 5 {
            // A code is at most 30 bits, so more than 56 bits in flight
            // means the stream never matched and the shifts below would
            // overflow a u64.
            if nbits > 56 {
                return Err("HPACK: huffman stream does not decode".into());
            }
            let mut found = None;
            for len in 5..=30u32 {
                if nbits < len {
                    break;
                }
                let prefix = (acc >> (nbits - len)) as u32;
                let start = HUFF_LEN_START[len as usize] as usize;
                let end = HUFF_LEN_START[len as usize + 1] as usize;
                // Binary search of the code within its length.
                let mut lo = start;
                let mut hi = end;
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    let sym = HUFF_ORDER[mid] as usize;
                    let code = HUFF_CODE[sym];
                    if code == prefix {
                        found = Some(sym);
                        break;
                    }
                    if code < prefix {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                if let Some(sym) = found {
                    if sym == 256 {
                        return Err("HPACK: EOS in huffman".into());
                    }
                    out.push(sym as u8);
                    nbits -= len;
                    acc &= (1u64 << nbits) - 1;
                    break;
                }
            }
            if found.is_none() {
                break;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_small_block_with_a_long_header_list_is_refused() {
        // An entry of 4000 bytes for the table, that is then named by one byte.
        let mut block = vec![0x40, 1, b'a', 0x7f, 0xa1, 0x1e];
        block.extend_from_slice(&[b'x'; 4000]);
        assert_eq!(Decoder::new().decode(&block).unwrap()[0].1.len(), 4000);
        block.extend_from_slice(&[0xbe; 100]);
        assert!(Decoder::new().decode(&block).is_err());
    }

    #[test]
    fn a_string_longer_than_the_block_is_refused() {
        // The length is u32::MAX, which overflows an index of 32 bits.
        let block = [0x00, 0x7f, 0x80, 0xff, 0xff, 0xff, 0xf];
        assert!(Decoder::new().decode(&block).is_err());
    }
}
