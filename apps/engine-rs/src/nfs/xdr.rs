//! RFC 4506 XDR (External Data Representation) big-endian encoder & decoder.

use thiserror::Error;

pub const MAX_XDR_OPAQUE_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum XdrError {
    #[error("unexpected end of XDR buffer")]
    UnexpectedEof,
    #[error("invalid XDR boolean value: {0}")]
    InvalidBool(u32),
    #[error("invalid UTF-8 in XDR string")]
    InvalidUtf8,
    #[error("XDR opaque length {0} exceeds maximum allowed")]
    LengthExceeded(usize),
}

pub type XdrResult<T> = Result<T, XdrError>;

#[derive(Debug, Default, Clone)]
pub struct XdrEncoder {
    buf: Vec<u8>,
}

impl XdrEncoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_bool(&mut self, v: bool) {
        self.write_u32(if v { 1 } else { 0 });
    }

    pub fn write_fixed_opaque(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        let pad = (4 - (data.len() % 4)) % 4;
        for _ in 0..pad {
            self.buf.push(0);
        }
    }

    pub fn write_opaque(&mut self, data: &[u8]) {
        self.write_u32(data.len() as u32);
        self.write_fixed_opaque(data);
    }

    pub fn write_string(&mut self, s: &str) {
        self.write_opaque(s.as_bytes());
    }

    pub fn write_raw(&mut self, raw: &[u8]) {
        self.buf.extend_from_slice(raw);
    }
}

pub struct XdrDecoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrDecoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    pub fn read_u32(&mut self) -> XdrResult<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(XdrError::UnexpectedEof);
        }
        let val = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(val)
    }

    pub fn read_i32(&mut self) -> XdrResult<i32> {
        Ok(self.read_u32()? as i32)
    }

    pub fn read_u64(&mut self) -> XdrResult<u64> {
        if self.pos + 8 > self.buf.len() {
            return Err(XdrError::UnexpectedEof);
        }
        let val = u64::from_be_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(val)
    }

    pub fn read_bool(&mut self) -> XdrResult<bool> {
        match self.read_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(XdrError::InvalidBool(other)),
        }
    }

    pub fn read_fixed_opaque(&mut self, len: usize) -> XdrResult<&'a [u8]> {
        if len > MAX_XDR_OPAQUE_LEN {
            return Err(XdrError::LengthExceeded(len));
        }
        let pad = (4 - (len % 4)) % 4;
        let total = len.checked_add(pad).ok_or(XdrError::UnexpectedEof)?;
        if self.pos + total > self.buf.len() {
            return Err(XdrError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += total;
        Ok(slice)
    }

    pub fn read_opaque(&mut self) -> XdrResult<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_fixed_opaque(len)
    }

    pub fn read_string(&mut self) -> XdrResult<String> {
        let bytes = self.read_opaque()?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| XdrError::InvalidUtf8)
    }
}
