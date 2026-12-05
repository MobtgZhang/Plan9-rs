//! Messages in the Plan 9 Venti `02` and `04` protocols.

use alloc::{string::String, vec, vec::Vec};

use crate::{blocktype, Score, VentiError, VentiResult};

pub const MAXDATA: usize = 56 * 1024;
pub(crate) const MAX_FRAME: usize = MAXDATA + 6;
pub(crate) const MAX_STRING: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Rerror = 1,
    Tping = 2,
    Rping = 3,
    Thello = 4,
    Rhello = 5,
    Tgoodbye = 6,
    Tread = 12,
    Rread = 13,
    Twrite = 14,
    Rwrite = 15,
    Tsync = 16,
    Rsync = 17,
}

impl TryFrom<u8> for MsgType {
    type Error = VentiError;

    fn try_from(value: u8) -> VentiResult<Self> {
        use MsgType::*;
        Ok(match value {
            1 => Rerror,
            2 => Tping,
            3 => Rping,
            4 => Thello,
            5 => Rhello,
            6 => Tgoodbye,
            12 => Tread,
            13 => Rread,
            14 => Twrite,
            15 => Rwrite,
            16 => Tsync,
            17 => Rsync,
            _ => return Err(VentiError::InvalidMessage),
        })
    }
}

impl MsgType {
    pub fn is_request(&self) -> bool {
        self.response().is_some() || *self == Self::Tgoodbye
    }

    pub fn response(&self) -> Option<MsgType> {
        match self {
            Self::Tping => Some(Self::Rping),
            Self::Thello => Some(Self::Rhello),
            Self::Tread => Some(Self::Rread),
            Self::Twrite => Some(Self::Rwrite),
            Self::Tsync => Some(Self::Rsync),
            _ => None,
        }
    }
}

fn wire_type(kind: u32) -> VentiResult<u8> {
    use blocktype::*;
    Ok(match kind {
        ROOT => 1,
        META | DIR => 2,
        POINTER => 3,
        POINTER1..=POINTER6 => (kind - POINTER1) as u8 + 4,
        DATA | TEXT => 13,
        _ => return Err(VentiError::InvalidMessage),
    })
}

fn block_type(kind: u8) -> VentiResult<u32> {
    use blocktype::*;
    Ok(match kind {
        1 => ROOT,
        2 => DIR,
        3 => POINTER,
        4..=9 => u32::from(kind - 4) + POINTER1,
        13 => DATA,
        _ => return Err(VentiError::InvalidMessage),
    })
}

fn put_string(buffer: &mut Vec<u8>, value: &str) -> VentiResult<()> {
    if value.len() > MAX_STRING || value.as_bytes().contains(&0) {
        return Err(VentiError::InvalidMessage);
    }
    buffer.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buffer.extend_from_slice(value.as_bytes());
    Ok(())
}

fn take_string<'a>(body: &mut &'a [u8]) -> VentiResult<&'a str> {
    let (prefix, rest) = body
        .split_first_chunk::<2>()
        .ok_or(VentiError::InvalidMessage)?;
    let size = usize::from(u16::from_be_bytes(*prefix));
    let (value, rest) = rest
        .split_at_checked(size)
        .ok_or(VentiError::InvalidMessage)?;
    if size > MAX_STRING || value.contains(&0) {
        return Err(VentiError::InvalidMessage);
    }
    *body = rest;
    core::str::from_utf8(value).map_err(|_| VentiError::InvalidMessage)
}

#[derive(Debug, Clone)]
pub struct VtFcall {
    pub msgtype: MsgType,
    pub tag: u8,
    pub score: Option<Score>,
    pub block_type: Option<u32>,
    pub count: Option<u32>,
    pub data: Option<Vec<u8>>,
    pub error: Option<String>,
    pub version: Option<String>,
    pub sid: Option<String>,
}

impl VtFcall {
    pub fn new(msgtype: MsgType, tag: u8) -> Self {
        Self {
            msgtype,
            tag,
            score: None,
            block_type: None,
            count: None,
            data: None,
            error: None,
            version: None,
            sid: None,
        }
    }

    pub fn hello_client(version: &str) -> Self {
        Self {
            version: Some(version.into()),
            ..Self::new(MsgType::Thello, 0)
        }
    }

    pub fn read_request(tag: u8, score: Score, block_type: u32) -> Self {
        Self {
            score: Some(score),
            block_type: Some(block_type),
            count: Some(MAXDATA as u32),
            ..Self::new(MsgType::Tread, tag)
        }
    }

    pub fn write_request(tag: u8, score: Score, block_type: u32, data: Vec<u8>) -> Self {
        Self {
            score: Some(score),
            block_type: Some(block_type),
            count: Some(data.len() as u32),
            data: Some(data),
            ..Self::new(MsgType::Twrite, tag)
        }
    }

    pub fn ping(tag: u8) -> Self {
        Self::new(MsgType::Tping, tag)
    }
    pub fn sync(tag: u8) -> Self {
        Self::new(MsgType::Tsync, tag)
    }
    pub fn goodbye(tag: u8) -> Self {
        Self::new(MsgType::Tgoodbye, tag)
    }

    /// Encode a message payload, excluding its transport length prefix.
    pub fn pack(&self) -> VentiResult<Vec<u8>> {
        use MsgType::*;
        let mut buffer = vec![self.msgtype as u8, self.tag];
        let data = || {
            self.data
                .as_deref()
                .filter(|data| data.len() <= MAXDATA)
                .ok_or(VentiError::InvalidMessage)
        };
        let kind = || wire_type(self.block_type.ok_or(VentiError::InvalidMessage)?);
        let score = || self.score.as_ref().ok_or(VentiError::InvalidMessage);
        match self.msgtype {
            Thello => {
                put_string(
                    &mut buffer,
                    self.version.as_deref().ok_or(VentiError::InvalidMessage)?,
                )?;
                put_string(&mut buffer, "anonymous")?;
                buffer.extend_from_slice(&[0, 0, 0]);
            }
            Rhello => {
                put_string(
                    &mut buffer,
                    self.sid.as_deref().ok_or(VentiError::InvalidMessage)?,
                )?;
                buffer.extend_from_slice(&[0, 0]);
            }
            Tread => {
                buffer.extend_from_slice(score()?.as_bytes());
                buffer.extend_from_slice(&[kind()?, 0]);
                let count = self.count.unwrap_or(MAXDATA as u32);
                if let Ok(count) = u16::try_from(count) {
                    buffer.extend_from_slice(&count.to_be_bytes());
                } else {
                    buffer.extend_from_slice(&count.to_be_bytes());
                }
            }
            Rread => buffer.extend_from_slice(data()?),
            Twrite => {
                buffer.extend_from_slice(&[kind()?, 0, 0, 0]);
                buffer.extend_from_slice(data()?);
            }
            Rwrite => buffer.extend_from_slice(score()?.as_bytes()),
            Rerror => put_string(
                &mut buffer,
                self.error.as_deref().ok_or(VentiError::InvalidMessage)?,
            )?,
            Tping | Rping | Tsync | Rsync | Tgoodbye => (),
        }
        Ok(buffer)
    }

    /// Decode one complete, unframed message.
    pub fn unpack(buffer: &[u8]) -> VentiResult<(Self, usize)> {
        use MsgType::*;
        let (&[opcode, tag], mut body) = buffer
            .split_first_chunk::<2>()
            .ok_or(VentiError::InvalidMessage)?;
        let mut call = Self::new(MsgType::try_from(opcode)?, tag);
        match call.msgtype {
            Thello => {
                call.version = Some(take_string(&mut body)?.into());
                take_string(&mut body)?;
                let (&[_, crypto_count], rest) = body
                    .split_first_chunk::<2>()
                    .ok_or(VentiError::InvalidMessage)?;
                let (&codec_count, codecs) = rest
                    .get(usize::from(crypto_count)..)
                    .and_then(|tail| tail.split_first())
                    .ok_or(VentiError::InvalidMessage)?;
                if codecs.len() != usize::from(codec_count) {
                    return Err(VentiError::InvalidMessage);
                }
            }
            Rhello => {
                call.sid = Some(take_string(&mut body)?.into());
                if body != [0, 0] {
                    return Err(VentiError::protocol("unsupported Venti crypto or codec"));
                }
            }
            Tread => {
                let (&score, fields) = body
                    .split_first_chunk::<20>()
                    .ok_or(VentiError::InvalidMessage)?;
                let (kind, count) = match fields {
                    [kind, 0, high, low] => (*kind, u32::from(u16::from_be_bytes([*high, *low]))),
                    [kind, 0, a, b, c, d] => (*kind, u32::from_be_bytes([*a, *b, *c, *d])),
                    _ => return Err(VentiError::InvalidMessage),
                };
                call.score = Some(Score(score));
                call.block_type = Some(block_type(kind)?);
                call.count = Some(count);
            }
            Rread if body.len() <= MAXDATA => {
                call.count = Some(body.len() as u32);
                call.data = Some(body.to_vec());
            }
            Twrite => {
                let (&[kind, 0, 0, 0], data) = body
                    .split_first_chunk::<4>()
                    .ok_or(VentiError::InvalidMessage)?
                else {
                    return Err(VentiError::InvalidMessage);
                };
                if data.len() > MAXDATA {
                    return Err(VentiError::InvalidMessage);
                }
                call.block_type = Some(block_type(kind)?);
                call.count = Some(data.len() as u32);
                call.data = Some(data.to_vec());
            }
            Rwrite => call.score = Some(Score::from_slice(body)?),
            Rerror => {
                call.error = Some(take_string(&mut body)?.into());
                if !body.is_empty() {
                    return Err(VentiError::InvalidMessage);
                }
            }
            Tping | Rping | Tsync | Rsync | Tgoodbye if body.is_empty() => (),
            _ => return Err(VentiError::InvalidMessage),
        }
        Ok((call, buffer.len()))
    }
}
