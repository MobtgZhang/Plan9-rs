//! Plumb Message Unpacking
//!
//! Implements the plumbunpack and plumbunpackpartial functions.

use alloc::boxed::Box;
use alloc::string::ToString;

use crate::attr::Plumbattr;
use crate::error::PlumbError;
use crate::message::Plumbmsg;
use crate::pack::{get_data_offset, get_expected_size};

/// Parse a single line from the buffer (up to newline, not including it)
fn parse_line(buf: &[u8], start: usize) -> Option<(&str, usize)> {
    let mut i = start;
    while i < buf.len() && buf[i] != b'\n' {
        i += 1;
    }

    if i >= buf.len() {
        return None; // No newline found
    }

    let line = core::str::from_utf8(&buf[start..i]).ok()?;
    Some((line, i + 1)) // Return line and position after newline
}

/// Unpack an attribute string into a Plumbattr list
///
/// Format: `name=value name=value ...`
/// Values enclosed in single quotes have escaped quotes handled.
pub fn unpack_attr(s: &str) -> Result<Option<Box<Plumbattr>>, PlumbError> {
    let mut first = None;
    let mut current = &mut first;
    let mut remaining = s.trim_start_matches(' ');
    while !remaining.is_empty() {
        let (name, rest) = remaining.split_once('=').ok_or(PlumbError::UnpackError)?;
        if name.is_empty() || name.contains('\0') || name.chars().any(char::is_whitespace) {
            return Err(PlumbError::UnpackError);
        }
        let value;
        if let Some(mut quoted) = rest.strip_prefix('\'') {
            let mut decoded = alloc::string::String::new();
            loop {
                let (prefix, after) = quoted.split_once('\'').ok_or(PlumbError::UnpackError)?;
                decoded.push_str(prefix);
                if let Some(next) = after.strip_prefix('\'') {
                    decoded.push('\'');
                    quoted = next;
                } else {
                    if !after.is_empty() && !after.starts_with(' ') {
                        return Err(PlumbError::UnpackError);
                    }
                    value = decoded;
                    remaining = after;
                    break;
                }
            }
        } else {
            let end = rest.find(' ').unwrap_or(rest.len());
            value = rest[..end].to_string();
            remaining = &rest[end..];
        }
        if value.contains('\0') {
            return Err(PlumbError::UnpackError);
        }
        let attr = current.insert(Box::new(Plumbattr::new(name, &value)));
        current = &mut attr.next;
        remaining = remaining.trim_start_matches(' ');
    }
    Ok(first)
}

/// Unpack a complete plumb message from wire format
pub fn plumbunpack(buf: &[u8]) -> Result<Plumbmsg, PlumbError> {
    let (msg, _) = plumbunpackpartial(buf, false)?;
    Ok(msg)
}

/// Unpack a plumb message, potentially partial
///
/// If `partial` is true, this will return as much of the message as possible
/// even if the data is incomplete.
///
/// Returns `(message, bytes_consumed)` on success.
pub fn plumbunpackpartial(buf: &[u8], partial: bool) -> Result<(Plumbmsg, usize), PlumbError> {
    if buf.is_empty() {
        return Err(PlumbError::UnpackError);
    }

    let mut pos = 0;

    // Parse src
    let (src, new_pos) = parse_line(buf, pos).ok_or(PlumbError::UnpackError)?;
    pos = new_pos;

    // Parse dst
    let (dst, new_pos) = parse_line(buf, pos).ok_or(PlumbError::UnpackError)?;
    pos = new_pos;

    // Parse wdir
    let (wdir, new_pos) = parse_line(buf, pos).ok_or(PlumbError::UnpackError)?;
    pos = new_pos;
    let wdir = if wdir.is_empty() {
        None
    } else {
        Some(wdir.to_string())
    };

    // Parse type
    let (mtype, new_pos) = parse_line(buf, pos).ok_or(PlumbError::UnpackError)?;
    pos = new_pos;

    // Parse attrs
    let (attrs_str, new_pos) = parse_line(buf, pos).ok_or(PlumbError::UnpackError)?;
    pos = new_pos;
    let attr = unpack_attr(attrs_str)?;

    // Parse ndata
    let (_, new_pos) = parse_line(buf, pos).ok_or(PlumbError::UnpackError)?;
    pos = new_pos;
    let ndata = get_expected_size(buf).ok_or(PlumbError::UnpackError)?;

    // Get data
    if buf.len() < pos {
        return Err(PlumbError::UnpackError);
    }

    let data_available = buf.len() - pos;

    if data_available < ndata {
        if partial {
            // Return partial data
            let mut data = alloc::vec::Vec::new();
            data.extend_from_slice(&buf[pos..]);
            return Ok((
                Plumbmsg {
                    src: src.to_string(),
                    dst: dst.to_string(),
                    wdir,
                    mtype: mtype.to_string(),
                    attr,
                    ndata,
                    data,
                },
                buf.len(),
            ));
        } else {
            return Err(PlumbError::UnpackError);
        }
    }

    let data = buf[pos..pos + ndata].to_vec();
    let end_pos = pos + ndata;

    Ok((
        Plumbmsg {
            src: src.to_string(),
            dst: dst.to_string(),
            wdir,
            mtype: mtype.to_string(),
            attr,
            ndata,
            data,
        },
        end_pos,
    ))
}

/// Get the number of additional bytes needed to complete the message
pub fn plumbneedmore(buf: &[u8]) -> Option<usize> {
    let end = get_data_offset(buf)?.checked_add(get_expected_size(buf)?)?;
    Some(end.saturating_sub(buf.len()))
}
