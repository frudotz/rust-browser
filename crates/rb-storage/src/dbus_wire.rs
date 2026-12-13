//! Minimal, bounds-checked, zero-dependency D-Bus binary wire codec & `DBUS_SESSION_BUS_ADDRESS`
//! parser for `org.freedesktop.secrets` (`rb-storage`).
//!
//! Security invariants:
//! - Strictly enforces D-Bus alignment rules (`y`/`g`=1, `b`/`u`/`s`/`o`/`a`=4, `(...)`/`{...}`=8,
//!   including empty-array element-alignment padding per D-Bus Specification v0.42).
//! - Rejects non-local / remote transports (`tcp:`, `nonce-tcp:`, `autolaunch:`, etc.); accepts
//!   ONLY local `unix:path=...` (absolute, no `..`, no NUL) and `unix:abstract=...` (no NUL).
//! - Caps header fields (`64 KiB`) and body size (`256 KiB`) before allocation.
//! - Wraps decoded secret-bearing buffers in `Zeroizing<Vec<u8>>` so key material is wiped on drop.

use crate::vault::VaultError;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const DBUS_MAX_FIELDS_BYTES: usize = 64 * 1024;
pub const DBUS_MAX_BODY_BYTES: usize = 256 * 1024;
pub const DBUS_MAX_UNIX_PATH_BYTES: usize = 107;

pub const MSG_TYPE_METHOD_CALL: u8 = 1;
pub const MSG_TYPE_METHOD_RETURN: u8 = 2;
pub const MSG_TYPE_ERROR: u8 = 3;
pub const MSG_TYPE_SIGNAL: u8 = 4;

pub const HDR_PATH: u8 = 1;
pub const HDR_INTERFACE: u8 = 2;
pub const HDR_MEMBER: u8 = 3;
pub const HDR_ERROR_NAME: u8 = 4;
pub const HDR_REPLY_SERIAL: u8 = 5;
pub const HDR_DESTINATION: u8 = 6;
pub const HDR_SENDER: u8 = 7;
pub const HDR_SIGNATURE: u8 = 8;
pub const HDR_UNIX_FDS: u8 = 9;

/// Validated local Unix-domain D-Bus transport address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnixBusAddress {
    Path(String),
    Abstract(Vec<u8>),
}

/// Parse `DBUS_SESSION_BUS_ADDRESS` accepting ONLY local `unix:path=...` or `unix:abstract=...`.
/// Rejects any address containing remote/network transports (`tcp:`, `nonce-tcp:`, etc.), invalid
/// unescaped characters or percent-escapes, NUL bytes, relative or traversal paths, and addresses
/// exceeding `sockaddr_un.sun_path`.
pub fn parse_unix_dbus_address(addr: &str) -> Result<UnixBusAddress, VaultError> {
    if addr.is_empty() || addr.len() > 4096 || addr.contains('\0') {
        return Err(VaultError::OsKeychainUnavailable(
            "linux_dbus_invalid_address",
        ));
    }
    let mut selected: Option<UnixBusAddress> = None;
    for entry in addr.split(';') {
        if entry.is_empty() {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_dbus_malformed_unix_address",
            ));
        }
        let Some((transport, params)) = entry.split_once(':') else {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_dbus_malformed_unix_address",
            ));
        };
        if transport != "unix" {
            // Whole-list rejection: never accept mixed remote/local address lists.
            return Err(VaultError::OsKeychainUnavailable(
                "linux_dbus_unsupported_transport",
            ));
        }
        let mut path: Option<String> = None;
        let mut abstract_name: Option<Vec<u8>> = None;
        let mut malformed = false;

        for kv in params.split(',') {
            if kv.is_empty() {
                malformed = true;
                break;
            }
            let Some((k, raw_v)) = kv.split_once('=') else {
                malformed = true;
                break;
            };
            let Ok(decoded) = percent_decode_dbus(raw_v) else {
                malformed = true;
                break;
            };
            if decoded.contains(&0) {
                malformed = true;
                break;
            }
            match k {
                "path" => {
                    if path.is_some() {
                        malformed = true;
                        break;
                    }
                    let Ok(s) = String::from_utf8(decoded) else {
                        malformed = true;
                        break;
                    };
                    if !is_safe_unix_socket_path(&s) {
                        malformed = true;
                        break;
                    }
                    path = Some(s);
                }
                "abstract" => {
                    if abstract_name.is_some()
                        || decoded.is_empty()
                        || decoded.len() >= DBUS_MAX_UNIX_PATH_BYTES
                    {
                        malformed = true;
                        break;
                    }
                    abstract_name = Some(decoded);
                }
                "guid" => {}
                _ => {}
            }
        }
        if malformed {
            return Err(VaultError::OsKeychainUnavailable(
                "linux_dbus_malformed_unix_address",
            ));
        }
        let parsed = match (path, abstract_name) {
            (Some(p), None) => UnixBusAddress::Path(p),
            (None, Some(a)) => UnixBusAddress::Abstract(a),
            _ => {
                return Err(VaultError::OsKeychainUnavailable(
                    "linux_dbus_malformed_unix_address",
                ));
            }
        };
        if selected.is_none() {
            selected = Some(parsed);
        }
    }
    selected.ok_or(VaultError::OsKeychainUnavailable(
        "linux_dbus_unsupported_transport",
    ))
}

pub fn is_safe_unix_socket_path(s: &str) -> bool {
    if !s.starts_with('/') || s.len() > DBUS_MAX_UNIX_PATH_BYTES || s.contains('\0') {
        return false;
    }
    for seg in s.split('/') {
        if seg == ".." {
            return false;
        }
    }
    true
}

fn percent_decode_dbus(raw: &str) -> Result<Vec<u8>, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(())?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b'\\' | b'.' | b'*')
        {
            // Per D-Bus Specification §"Addresses", only optionally-escaped safe ASCII bytes
            // `[0-9A-Za-z_\-./\*]` may appear unescaped in parameter values.
            out.push(b);
            i += 1;
        } else {
            return Err(());
        }
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validate a D-Bus object path per D-Bus Specification.
pub fn is_valid_object_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > 4096 {
        return false;
    }
    if path.len() > 1 && path.ends_with('/') {
        return false;
    }
    let mut prev_slash = false;
    for b in path.bytes() {
        if b == b'/' {
            if prev_slash {
                return false;
            }
            prev_slash = true;
        } else if b.is_ascii_alphanumeric() || b == b'_' {
            prev_slash = false;
        } else {
            return false;
        }
    }
    true
}

/// Little-endian D-Bus binary encoder (with automatic zeroization on drop for secret-bearing payloads).
pub struct DbusEncoder {
    buf: Zeroizing<Vec<u8>>,
}

impl DbusEncoder {
    pub fn new() -> Self {
        Self {
            buf: Zeroizing::new(Vec::new()),
        }
    }

    /// Pre-allocate exact/upper-bound capacity so writing secret key material never triggers a
    /// `Vec` reallocation that could leave unwiped copies in heap memory.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(capacity)),
        }
    }

    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }

    pub fn pad_to(&mut self, align: usize) {
        debug_assert!(align.is_power_of_two());
        let rem = self.buf.len() & (align - 1);
        if rem != 0 {
            let new_len = self.buf.len() + (align - rem);
            self.buf.resize(new_len, 0u8);
        }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.write_u32(u32::from(v));
    }

    pub fn write_u32(&mut self, v: u32) {
        self.pad_to(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_string(&mut self, s: &str) -> Result<(), VaultError> {
        if s.contains('\0') || s.len() > DBUS_MAX_BODY_BYTES {
            return Err(VaultError::IntegrityCheckFailed);
        }
        self.write_u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    pub fn write_object_path(&mut self, path: &str) -> Result<(), VaultError> {
        if !is_valid_object_path(path) {
            return Err(VaultError::IntegrityCheckFailed);
        }
        self.write_string(path)
    }

    pub fn write_signature(&mut self, sig: &str) -> Result<(), VaultError> {
        if sig.len() > 255 || sig.contains('\0') {
            return Err(VaultError::IntegrityCheckFailed);
        }
        self.write_u8(sig.len() as u8);
        self.buf.extend_from_slice(sig.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    pub fn write_byte_array(&mut self, bytes: &[u8]) -> Result<(), VaultError> {
        if bytes.len() > DBUS_MAX_BODY_BYTES {
            return Err(VaultError::IntegrityCheckFailed);
        }
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Encode a D-Bus array with exact element alignment (including empty-array alignment padding).
    pub fn write_array<F>(&mut self, elem_align: usize, f: F) -> Result<(), VaultError>
    where
        F: FnOnce(&mut Self) -> Result<(), VaultError>,
    {
        self.pad_to(4);
        let len_pos = self.buf.len();
        self.buf.extend_from_slice(&0u32.to_le_bytes());
        self.pad_to(elem_align);
        let start_pos = self.buf.len();
        f(self)?;
        let byte_len = self.buf.len() - start_pos;
        if byte_len > DBUS_MAX_BODY_BYTES {
            return Err(VaultError::IntegrityCheckFailed);
        }
        self.buf[len_pos..len_pos + 4].copy_from_slice(&(byte_len as u32).to_le_bytes());
        Ok(())
    }

    pub fn write_dict_ss(&mut self, entries: &[(&str, &str)]) -> Result<(), VaultError> {
        self.write_array(8, |enc| {
            for (k, v) in entries {
                enc.pad_to(8);
                enc.write_string(k)?;
                enc.write_string(v)?;
            }
            Ok(())
        })
    }

    pub fn write_variant_string(&mut self, s: &str) -> Result<(), VaultError> {
        self.write_signature("s")?;
        self.write_string(s)
    }

    pub fn write_variant_dict_ss(&mut self, entries: &[(&str, &str)]) -> Result<(), VaultError> {
        self.write_signature("a{ss}")?;
        self.write_dict_ss(entries)
    }

    pub fn write_object_path_array(&mut self, paths: &[&str]) -> Result<(), VaultError> {
        self.write_array(4, |enc| {
            for p in paths {
                enc.write_object_path(p)?;
            }
            Ok(())
        })
    }
}

/// Encode a complete D-Bus `METHOD_CALL` wire frame (header + 8-byte alignment + body).
pub fn encode_method_call(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    signature: &str,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if serial == 0 || body.len() > DBUS_MAX_BODY_BYTES {
        return Err(VaultError::IntegrityCheckFailed);
    }
    // Pre-allocate full header + body capacity so extending with a secret-bearing body never
    // triggers reallocation of the Zeroizing buffer.
    let estimated_cap = 256
        + destination.len()
        + path.len()
        + interface.len()
        + member.len()
        + signature.len()
        + body.len();
    let mut enc = DbusEncoder::with_capacity(estimated_cap);
    enc.write_u8(b'l'); // Little-endian
    enc.write_u8(MSG_TYPE_METHOD_CALL);
    enc.write_u8(0); // flags
    enc.write_u8(1); // protocol version
    enc.write_u32(body.len() as u32);
    enc.write_u32(serial);

    enc.write_array(8, |e| {
        // PATH ('o')
        e.pad_to(8);
        e.write_u8(HDR_PATH);
        e.write_signature("o")?;
        e.write_object_path(path)?;
        // INTERFACE ('s')
        e.pad_to(8);
        e.write_u8(HDR_INTERFACE);
        e.write_signature("s")?;
        e.write_string(interface)?;
        // MEMBER ('s')
        e.pad_to(8);
        e.write_u8(HDR_MEMBER);
        e.write_signature("s")?;
        e.write_string(member)?;
        // DESTINATION ('s')
        e.pad_to(8);
        e.write_u8(HDR_DESTINATION);
        e.write_signature("s")?;
        e.write_string(destination)?;
        // SIGNATURE ('g') when body is non-empty
        if !signature.is_empty() {
            e.pad_to(8);
            e.write_u8(HDR_SIGNATURE);
            e.write_signature("g")?;
            e.write_signature(signature)?;
        }
        Ok(())
    })?;

    enc.pad_to(8);
    let mut out = enc.into_zeroizing();
    out.extend_from_slice(body);
    Ok(out)
}

/// Encode a complete D-Bus `METHOD_RETURN` wire frame (used by the mock Secret Service server in tests).
#[cfg(test)]
pub fn encode_method_return(
    serial: u32,
    reply_serial: u32,
    signature: &str,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut enc = DbusEncoder::with_capacity(128 + signature.len() + body.len());
    enc.write_u8(b'l');
    enc.write_u8(MSG_TYPE_METHOD_RETURN);
    enc.write_u8(0);
    enc.write_u8(1);
    enc.write_u32(body.len() as u32);
    enc.write_u32(serial);
    enc.write_array(8, |e| {
        e.pad_to(8);
        e.write_u8(HDR_REPLY_SERIAL);
        e.write_signature("u")?;
        e.write_u32(reply_serial);
        if !signature.is_empty() {
            e.pad_to(8);
            e.write_u8(HDR_SIGNATURE);
            e.write_signature("g")?;
            e.write_signature(signature)?;
        }
        Ok(())
    })?;
    enc.pad_to(8);
    let mut out = enc.into_zeroizing();
    out.extend_from_slice(body);
    Ok(out)
}

/// Encode a D-Bus `ERROR` wire frame (used by the mock Secret Service server in tests).
#[cfg(test)]
pub fn encode_error_reply(
    serial: u32,
    reply_serial: u32,
    error_name: &str,
    error_message: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut body = DbusEncoder::new();
    body.write_string(error_message)?;
    let body_bytes = body.into_zeroizing();

    let mut enc = DbusEncoder::with_capacity(128 + error_name.len() + body_bytes.len());
    enc.write_u8(b'l');
    enc.write_u8(MSG_TYPE_ERROR);
    enc.write_u8(0);
    enc.write_u8(1);
    enc.write_u32(body_bytes.len() as u32);
    enc.write_u32(serial);
    enc.write_array(8, |e| {
        e.pad_to(8);
        e.write_u8(HDR_ERROR_NAME);
        e.write_signature("s")?;
        e.write_string(error_name)?;
        e.pad_to(8);
        e.write_u8(HDR_REPLY_SERIAL);
        e.write_signature("u")?;
        e.write_u32(reply_serial);
        e.pad_to(8);
        e.write_u8(HDR_SIGNATURE);
        e.write_signature("g")?;
        e.write_signature("s")?;
        Ok(())
    })?;
    enc.pad_to(8);
    let mut out = enc.into_zeroizing();
    out.extend_from_slice(&body_bytes);
    Ok(out)
}

/// Bounds-checked D-Bus binary decoder supporting both little-endian (`'l'`) and big-endian (`'B'`).
pub struct DbusDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    little_endian: bool,
}

impl<'a> DbusDecoder<'a> {
    pub fn new(data: &'a [u8], little_endian: bool) -> Self {
        Self {
            data,
            pos: 0,
            little_endian,
        }
    }

    #[cfg(test)]
    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn align(&mut self, align: usize) -> Result<(), VaultError> {
        debug_assert!(align.is_power_of_two());
        let rem = self.pos & (align - 1);
        if rem != 0 {
            let pad = align - rem;
            if self
                .pos
                .checked_add(pad)
                .is_none_or(|n| n > self.data.len())
            {
                return Err(VaultError::IntegrityCheckFailed);
            }
            self.pos += pad;
        }
        Ok(())
    }

    pub fn read_u8(&mut self) -> Result<u8, VaultError> {
        if self.pos >= self.data.len() {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn read_u32(&mut self) -> Result<u32, VaultError> {
        self.align(4)?;
        let end = self
            .pos
            .checked_add(4)
            .ok_or(VaultError::IntegrityCheckFailed)?;
        if end > self.data.len() {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let raw = [
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ];
        self.pos = end;
        Ok(if self.little_endian {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    }

    pub fn read_bool(&mut self) -> Result<bool, VaultError> {
        match self.read_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(VaultError::IntegrityCheckFailed),
        }
    }

    pub fn read_string(&mut self) -> Result<String, VaultError> {
        let len = self.read_u32()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .and_then(|n| n.checked_add(1))
            .ok_or(VaultError::IntegrityCheckFailed)?;
        if end > self.data.len() || self.data[self.pos + len] != 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let slice = &self.data[self.pos..self.pos + len];
        if slice.contains(&0) {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let s = std::str::from_utf8(slice)
            .map_err(|_| VaultError::IntegrityCheckFailed)?
            .to_string();
        self.pos = end;
        Ok(s)
    }

    pub fn read_object_path(&mut self) -> Result<String, VaultError> {
        let path = self.read_string()?;
        if !is_valid_object_path(&path) {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok(path)
    }

    pub fn read_signature(&mut self) -> Result<String, VaultError> {
        let len = self.read_u8()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .and_then(|n| n.checked_add(1))
            .ok_or(VaultError::IntegrityCheckFailed)?;
        if end > self.data.len() || self.data[self.pos + len] != 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let slice = &self.data[self.pos..self.pos + len];
        if slice.contains(&0) {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let s = std::str::from_utf8(slice)
            .map_err(|_| VaultError::IntegrityCheckFailed)?
            .to_string();
        self.pos = end;
        Ok(s)
    }

    pub fn read_byte_array_zeroizing(&mut self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let len = self.read_u32()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(VaultError::IntegrityCheckFailed)?;
        if end > self.data.len() {
            return Err(VaultError::IntegrityCheckFailed);
        }
        let out = Zeroizing::new(self.data[self.pos..end].to_vec());
        self.pos = end;
        Ok(out)
    }

    pub fn read_array_bounds(&mut self, elem_align: usize) -> Result<usize, VaultError> {
        let byte_len = self.read_u32()? as usize;
        self.align(elem_align)?;
        let end = self
            .pos
            .checked_add(byte_len)
            .ok_or(VaultError::IntegrityCheckFailed)?;
        if end > self.data.len() {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok(end)
    }

    pub fn read_object_path_array(&mut self) -> Result<Vec<String>, VaultError> {
        let end = self.read_array_bounds(4)?;
        let mut out = Vec::new();
        while self.pos < end {
            out.push(self.read_object_path()?);
        }
        if self.pos != end {
            return Err(VaultError::IntegrityCheckFailed);
        }
        Ok(out)
    }

    /// Skip a single D-Bus value matching `sig` (supporting the subset used in D-Bus headers &
    /// `OpenSession` responses: `y`, `b`, `u`, `i`, `q`, `n`, `t`, `x`, `d`, `s`, `o`, `g`, `v`,
    /// `ay`, `as`, `ao`, `a{ss}`).
    pub fn skip_value(&mut self, sig: &str, depth: usize) -> Result<(), VaultError> {
        if depth > 8 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        match sig {
            "y" => {
                let _ = self.read_u8()?;
            }
            "n" | "q" => {
                self.align(2)?;
                let end = self
                    .pos
                    .checked_add(2)
                    .ok_or(VaultError::IntegrityCheckFailed)?;
                if end > self.data.len() {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                self.pos = end;
            }
            "b" | "u" | "i" | "h" => {
                let _ = self.read_u32()?;
            }
            "t" | "x" | "d" => {
                self.align(8)?;
                let end = self
                    .pos
                    .checked_add(8)
                    .ok_or(VaultError::IntegrityCheckFailed)?;
                if end > self.data.len() {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                self.pos = end;
            }
            "s" | "o" => {
                let _ = self.read_string()?;
            }
            "g" => {
                let _ = self.read_signature()?;
            }
            "v" => {
                let inner_sig = self.read_signature()?;
                self.skip_value(&inner_sig, depth + 1)?;
            }
            "ay" => {
                let end = self.read_array_bounds(1)?;
                self.pos = end;
            }
            "as" | "ao" => {
                let end = self.read_array_bounds(4)?;
                self.pos = end;
            }
            "a{ss}" => {
                let end = self.read_array_bounds(8)?;
                self.pos = end;
            }
            _ => return Err(VaultError::IntegrityCheckFailed),
        }
        Ok(())
    }
}

/// Decoded D-Bus wire message header + zeroized body bytes.
#[allow(dead_code)]
pub struct DbusMessage {
    pub little_endian: bool,
    pub msg_type: u8,
    pub serial: u32,
    pub reply_serial: Option<u32>,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    pub error_name: Option<String>,
    pub signature: Option<String>,
    pub body: Zeroizing<Vec<u8>>,
}

/// Parse a D-Bus message header (fixed 16 bytes + header fields array bytes).
pub fn parse_message_header_prefix(
    prefix: &[u8; 16],
) -> Result<(bool, u8, u32, u32, usize), VaultError> {
    let little_endian = match prefix[0] {
        b'l' => true,
        b'B' => false,
        _ => return Err(VaultError::IntegrityCheckFailed),
    };
    let msg_type = prefix[1];
    let proto_version = prefix[3];
    if proto_version != 1 {
        return Err(VaultError::IntegrityCheckFailed);
    }
    let read_u32 = |off: usize| {
        let raw = [
            prefix[off],
            prefix[off + 1],
            prefix[off + 2],
            prefix[off + 3],
        ];
        if little_endian {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        }
    };
    let body_len = read_u32(4) as usize;
    let serial = read_u32(8);
    let fields_len = read_u32(12) as usize;
    if body_len > DBUS_MAX_BODY_BYTES || fields_len > DBUS_MAX_FIELDS_BYTES {
        return Err(VaultError::IntegrityCheckFailed);
    }
    Ok((little_endian, msg_type, serial, body_len as u32, fields_len))
}

/// Decode a complete D-Bus message from `(header_bytes, body_bytes)`.
pub fn decode_dbus_message(
    header_bytes: &[u8],
    body: Zeroizing<Vec<u8>>,
) -> Result<DbusMessage, VaultError> {
    if header_bytes.len() < 16 {
        return Err(VaultError::IntegrityCheckFailed);
    }
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&header_bytes[..16]);
    let (little_endian, msg_type, serial, body_len, fields_len) =
        parse_message_header_prefix(&prefix)?;
    if body.len() != body_len as usize {
        return Err(VaultError::IntegrityCheckFailed);
    }

    let mut dec = DbusDecoder::new(header_bytes, little_endian);
    dec.pos = 12; // start at `a(yv)` length field
    let end = dec.read_array_bounds(8)?;
    if end != 16 + fields_len {
        return Err(VaultError::IntegrityCheckFailed);
    }

    let mut reply_serial = None;
    let mut path = None;
    let mut interface = None;
    let mut member = None;
    let mut error_name = None;
    let mut signature = None;
    let mut seen_known_mask: u32 = 0;

    while dec.pos < end {
        dec.align(8)?;
        let code = dec.read_u8()?;
        let vsig = dec.read_signature()?;
        if code == 0 {
            return Err(VaultError::IntegrityCheckFailed);
        }
        if code <= HDR_UNIX_FDS {
            let bit = 1u32 << code;
            if (seen_known_mask & bit) != 0 {
                // D-Bus spec forbids repeated header fields.
                return Err(VaultError::IntegrityCheckFailed);
            }
            seen_known_mask |= bit;
        }
        match code {
            HDR_PATH => {
                if vsig != "o" {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                path = Some(dec.read_object_path()?);
            }
            HDR_INTERFACE => {
                if vsig != "s" {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                interface = Some(dec.read_string()?);
            }
            HDR_MEMBER => {
                if vsig != "s" {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                member = Some(dec.read_string()?);
            }
            HDR_ERROR_NAME => {
                if vsig != "s" {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                error_name = Some(dec.read_string()?);
            }
            HDR_REPLY_SERIAL => {
                if vsig != "u" {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                reply_serial = Some(dec.read_u32()?);
            }
            HDR_DESTINATION | HDR_SENDER => {
                if vsig != "s" {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                let _ = dec.read_string()?;
            }
            HDR_SIGNATURE => {
                if vsig != "g" {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                signature = Some(dec.read_signature()?);
            }
            HDR_UNIX_FDS => {
                if vsig != "u" {
                    return Err(VaultError::IntegrityCheckFailed);
                }
                let _ = dec.read_u32()?;
            }
            _ => dec.skip_value(&vsig, 0)?,
        }
    }
    if dec.pos != end {
        return Err(VaultError::IntegrityCheckFailed);
    }

    Ok(DbusMessage {
        little_endian,
        msg_type,
        serial,
        reply_serial,
        path,
        interface,
        member,
        error_name,
        signature,
        body,
    })
}

/// Decoded Secret Service `GetSecrets` entry: `(session_path, params, secret_value, content_type)`.
#[allow(dead_code)]
pub struct DecodedSecretEntry {
    pub session_path: String,
    pub params: Zeroizing<Vec<u8>>,
    pub value: Zeroizing<Vec<u8>>,
    pub content_type: String,
}

/// Decode `org.freedesktop.Secret.Service.GetSecrets` reply (`a{o(oayays)}`).
pub fn decode_get_secrets_reply(
    msg: &DbusMessage,
) -> Result<BTreeMap<String, DecodedSecretEntry>, VaultError> {
    let mut dec = DbusDecoder::new(&msg.body, msg.little_endian);
    let end = dec.read_array_bounds(8)?;
    let mut map = BTreeMap::new();
    while dec.pos < end {
        dec.align(8)?;
        let item_path = dec.read_object_path()?;
        dec.align(8)?;
        let session_path = dec.read_object_path()?;
        let params = dec.read_byte_array_zeroizing()?;
        let value = dec.read_byte_array_zeroizing()?;
        let content_type = dec.read_string()?;
        if map
            .insert(
                item_path,
                DecodedSecretEntry {
                    session_path,
                    params,
                    value,
                    content_type,
                },
            )
            .is_some()
        {
            // Duplicate dictionary keys are corrupt per D-Bus specification.
            return Err(VaultError::IntegrityCheckFailed);
        }
    }
    if dec.pos != end || dec.remaining() != 0 {
        return Err(VaultError::IntegrityCheckFailed);
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_unix_dbus_addresses_and_rejects_remote_or_traversal() {
        assert_eq!(
            parse_unix_dbus_address("unix:path=/run/user/1000/bus").unwrap(),
            UnixBusAddress::Path("/run/user/1000/bus".into())
        );
        assert_eq!(
            parse_unix_dbus_address("unix:path=/tmp/rb%20bus/sock,guid=abc").unwrap(),
            UnixBusAddress::Path("/tmp/rb bus/sock".into())
        );
        assert_eq!(
            parse_unix_dbus_address("unix:abstract=/tmp/dbus-test123").unwrap(),
            UnixBusAddress::Abstract(b"/tmp/dbus-test123".to_vec())
        );
        // Remote & unsafe addresses MUST fail closed!
        assert!(matches!(
            parse_unix_dbus_address("tcp:host=127.0.0.1,port=5555"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        assert!(matches!(
            parse_unix_dbus_address("nonce-tcp:host=127.0.0.1,port=5555"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        assert!(matches!(
            parse_unix_dbus_address("unix:path=/run/user/../etc/passwd"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        assert!(matches!(
            parse_unix_dbus_address("unix:path=relative/bus"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        assert!(matches!(
            parse_unix_dbus_address("unix:path=/run/user/1000/bus%00evil"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        assert!(matches!(
            parse_unix_dbus_address("unix:path=/a,abstract=b"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        // Mixed remote + local list MUST be rejected wholesale!
        assert!(matches!(
            parse_unix_dbus_address("tcp:host=127.0.0.1,port=5555;unix:path=/run/user/1000/bus"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        assert!(matches!(
            parse_unix_dbus_address("unix:path=/run/user/1000/bus;tcp:host=127.0.0.1,port=5555"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
        // Unescaped prohibited characters (space) MUST be rejected!
        assert!(matches!(
            parse_unix_dbus_address("unix:path=/tmp/has space/bus"),
            Err(VaultError::OsKeychainUnavailable(_))
        ));
    }

    #[test]
    fn encodes_and_decodes_method_call_and_get_secrets_with_exact_alignment() {
        let mut body = DbusEncoder::new();
        body.write_string("plain").unwrap();
        body.write_variant_string("").unwrap();
        let raw_body = body.into_zeroizing();

        let frame = encode_method_call(
            7,
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
            "OpenSession",
            "sv",
            &raw_body,
        )
        .unwrap();

        let header_len = frame.len() - raw_body.len();
        assert_eq!(header_len % 8, 0, "header must be 8-byte aligned");
        let msg = decode_dbus_message(
            &frame[..header_len],
            Zeroizing::new(frame[header_len..].to_vec()),
        )
        .unwrap();
        assert_eq!(msg.msg_type, MSG_TYPE_METHOD_CALL);
        assert_eq!(msg.serial, 7);
        assert_eq!(msg.path.as_deref(), Some("/org/freedesktop/secrets"));
        assert_eq!(
            msg.interface.as_deref(),
            Some("org.freedesktop.Secret.Service")
        );
        assert_eq!(msg.member.as_deref(), Some("OpenSession"));
        assert_eq!(msg.signature.as_deref(), Some("sv"));

        // Verify `a{o(oayays)}` round-trip with 32-byte key
        let mut sec_body = DbusEncoder::new();
        let key_bytes = [0xABu8; 32];
        sec_body
            .write_array(8, |enc| {
                enc.pad_to(8);
                enc.write_object_path("/org/freedesktop/secrets/collection/default/1")?;
                enc.pad_to(8);
                enc.write_object_path("/org/freedesktop/secrets/session/s1")?;
                enc.write_byte_array(&[])?;
                enc.write_byte_array(&key_bytes)?;
                enc.write_string("application/octet-stream")?;
                Ok(())
            })
            .unwrap();
        let sec_raw = sec_body.into_zeroizing();
        let reply = encode_method_return(8, 7, "a{o(oayays)}", &sec_raw).unwrap();
        let r_hdr = reply.len() - sec_raw.len();
        let decoded =
            decode_dbus_message(&reply[..r_hdr], Zeroizing::new(reply[r_hdr..].to_vec())).unwrap();
        let map = decode_get_secrets_reply(&decoded).unwrap();
        let entry = map
            .get("/org/freedesktop/secrets/collection/default/1")
            .expect("item entry");
        assert_eq!(entry.session_path, "/org/freedesktop/secrets/session/s1");
        assert!(entry.params.is_empty());
        assert_eq!(&*entry.value, &key_bytes);
        assert_eq!(entry.content_type, "application/octet-stream");

        // Exercise remaining codec helpers (dict variant, object path array, bool, skip_value, error reply)
        let mut extra = DbusEncoder::new();
        extra.write_bool(true);
        extra
            .write_variant_dict_ss(&[("application", "rust-browser")])
            .unwrap();
        extra
            .write_object_path_array(&["/org/freedesktop/secrets"])
            .unwrap();
        let extra_raw = extra.into_zeroizing();
        let mut edec = DbusDecoder::new(&extra_raw, true);
        assert!(edec.read_bool().unwrap());
        edec.skip_value("v", 0).unwrap();
        assert_eq!(
            edec.read_object_path_array().unwrap(),
            vec!["/org/freedesktop/secrets".to_string()]
        );
        assert_eq!(edec.remaining(), 0);
        assert_eq!(edec.pos(), extra_raw.len());

        let err_frame =
            encode_error_reply(9, 7, "org.freedesktop.Secret.Error.IsLocked", "locked").unwrap();
        let mut pfx = [0u8; 16];
        pfx.copy_from_slice(&err_frame[..16]);
        let (_, mt, ser, blen, flen) = parse_message_header_prefix(&pfx).unwrap();
        assert_eq!(mt, MSG_TYPE_ERROR);
        assert_eq!(ser, 9);
        let hdr_unpadded = 16 + flen;
        let hdr_total = hdr_unpadded + (8 - (hdr_unpadded % 8)) % 8;
        let err_msg = decode_dbus_message(
            &err_frame[..hdr_total],
            Zeroizing::new(err_frame[hdr_total..hdr_total + blen as usize].to_vec()),
        )
        .unwrap();
        assert_eq!(
            err_msg.error_name.as_deref(),
            Some("org.freedesktop.Secret.Error.IsLocked")
        );
        assert_eq!(err_msg.reply_serial, Some(7));
        assert_eq!(MSG_TYPE_SIGNAL, 4);
        assert_eq!(HDR_SENDER, 7);

        // Reject wrong-typed known header (REPLY_SERIAL encoded as 's' instead of 'u')
        let mut bad_hdr = DbusEncoder::new();
        bad_hdr.write_u8(b'l');
        bad_hdr.write_u8(MSG_TYPE_METHOD_RETURN);
        bad_hdr.write_u8(0);
        bad_hdr.write_u8(1);
        bad_hdr.write_u32(0);
        bad_hdr.write_u32(10);
        bad_hdr
            .write_array(8, |e| {
                e.pad_to(8);
                e.write_u8(HDR_REPLY_SERIAL);
                e.write_signature("s")?;
                e.write_string("not-a-u32")?;
                Ok(())
            })
            .unwrap();
        bad_hdr.pad_to(8);
        let bad_hdr_bytes = bad_hdr.into_zeroizing();
        assert!(matches!(
            decode_dbus_message(&bad_hdr_bytes, Zeroizing::new(Vec::new())),
            Err(VaultError::IntegrityCheckFailed)
        ));

        // Reject repeated known header field
        let mut dup_hdr = DbusEncoder::new();
        dup_hdr.write_u8(b'l');
        dup_hdr.write_u8(MSG_TYPE_METHOD_RETURN);
        dup_hdr.write_u8(0);
        dup_hdr.write_u8(1);
        dup_hdr.write_u32(0);
        dup_hdr.write_u32(11);
        dup_hdr
            .write_array(8, |e| {
                e.pad_to(8);
                e.write_u8(HDR_REPLY_SERIAL);
                e.write_signature("u")?;
                e.write_u32(1);
                e.pad_to(8);
                e.write_u8(HDR_REPLY_SERIAL);
                e.write_signature("u")?;
                e.write_u32(2);
                Ok(())
            })
            .unwrap();
        dup_hdr.pad_to(8);
        let dup_hdr_bytes = dup_hdr.into_zeroizing();
        assert!(matches!(
            decode_dbus_message(&dup_hdr_bytes, Zeroizing::new(Vec::new())),
            Err(VaultError::IntegrityCheckFailed)
        ));

        // Reject duplicate dictionary keys and trailing body bytes in GetSecrets reply
        let mut dup_sec = DbusEncoder::new();
        dup_sec
            .write_array(8, |enc| {
                for _ in 0..2 {
                    enc.pad_to(8);
                    enc.write_object_path("/org/freedesktop/secrets/collection/default/1")?;
                    enc.pad_to(8);
                    enc.write_object_path("/org/freedesktop/secrets/session/s1")?;
                    enc.write_byte_array(&[])?;
                    enc.write_byte_array(&key_bytes)?;
                    enc.write_string("application/octet-stream")?;
                }
                Ok(())
            })
            .unwrap();
        let dup_sec_raw = dup_sec.into_zeroizing();
        let dup_reply = encode_method_return(12, 7, "a{o(oayays)}", &dup_sec_raw).unwrap();
        let dr_hdr = dup_reply.len() - dup_sec_raw.len();
        let dup_msg = decode_dbus_message(
            &dup_reply[..dr_hdr],
            Zeroizing::new(dup_reply[dr_hdr..].to_vec()),
        )
        .unwrap();
        assert!(matches!(
            decode_get_secrets_reply(&dup_msg),
            Err(VaultError::IntegrityCheckFailed)
        ));

        let mut trailing = sec_raw.to_vec();
        trailing.extend_from_slice(&[0u8; 4]);
        let trail_reply = encode_method_return(13, 7, "a{o(oayays)}", &trailing).unwrap();
        let tr_hdr = trail_reply.len() - trailing.len();
        let trail_msg = decode_dbus_message(
            &trail_reply[..tr_hdr],
            Zeroizing::new(trail_reply[tr_hdr..].to_vec()),
        )
        .unwrap();
        assert!(matches!(
            decode_get_secrets_reply(&trail_msg),
            Err(VaultError::IntegrityCheckFailed)
        ));
    }
}
