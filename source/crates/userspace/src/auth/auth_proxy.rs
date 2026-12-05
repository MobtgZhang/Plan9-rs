//! Auth Proxy - Authentication Proxy Implementation
//!
//! This module implements the Plan 9 authentication proxy for connecting
//! to authentication servers through factotum.
//!
//! Reference: sys/src/libauth/auth_proxy.c

use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::sync::Arc;

pub(crate) const FACTOTUM_RPC: &str = "/mnt/factotum/rpc";

fn open_rpc(path: &str) -> Result<File, AuthError> {
    OpenOptions::new().read(true).write(true).open(path).map_err(|_| AuthError::IoError)
}

// ============================================================================
// Constants (from Plan 9 authsrv.h)
// ============================================================================

/// Authentication RPC maximum message size
pub const AUTH_RPC_MAX: usize = 8192;

/// Authentication authenticator length
pub use crate::auth::p9sk1::AUTHENTLEN;

/// Challenge length
pub const CHALLEN: usize = 8;

/// ARpc return codes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRpcRet {
    ARok = 0,
    ARdone = 1,
    ARphase = 2,
    ARneedkey = 3,
    ARbadkey = 4,
    ARerror = 5,
    ARtoobig = 6,      // Response too big for buffer
    ARtoosmall = 7,    // Buffer too small for write
    ARwritenext = 8,   // Continue write in next message
    ARgiveup = 100,
}

/// Authentication protocol version
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AuthProto {
    ARDefault = 0,
    ARv10 = 1,
}

/// Authentication info flags
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AuthInfoFlags {
    AfDefault = 0,
    AfCap = 1,       // capabilities included
    AfLong = 2,      // long term key
    AfShort = 4,     // short term key
    AfNoexpire = 8,  // don't expire
}

// ============================================================================
// Data Structures
// ============================================================================

/// Authenticator structure (wire format)
#[derive(Debug, Clone)]
pub struct Authenticator {
    /// Sequence number
    pub num: u8,
    /// Challenge response
    pub chal: [u8; CHALLEN],
    /// User ID
    pub id: u32,
}

impl Authenticator {
    /// Create a new authenticator
    pub fn new() -> Self {
        Self {
            num: 0,
            chal: [0u8; CHALLEN],
            id: 0,
        }
    }

    /// Get the wire size of this authenticator
    pub const fn wire_size(&self) -> usize {
        1 + CHALLEN + 4  // num + chal + id
    }
}

/// AuthInfo structure (from authentication server)
#[derive(Debug, Clone)]
pub struct AuthInfo {
    /// Real user ID
    pub cuid: String,
    /// Effective user ID
    pub suid: String,
    /// Capabilities
    pub cap: String,
    /// Secret (session key)
    pub secret: Vec<u8>,
    /// Secret length
    pub nsecret: usize,
    /// Authentication ID
    pub authid: String,
    /// Authentication domain
    pub authdom: String,
    /// Expiration time
    pub expire: i64,
    /// Flags
    pub flags: AuthInfoFlags,
}

impl AuthInfo {
    /// Create a new AuthInfo
    pub fn new() -> Self {
        Self {
            cuid: String::new(),
            suid: String::new(),
            cap: String::new(),
            secret: Vec::new(),
            nsecret: 0,
            authid: String::new(),
            authdom: String::new(),
            expire: 0,
            flags: AuthInfoFlags::AfDefault,
        }
    }
}

/// AuthRpc structure (for RPC to factotum)
#[derive(Debug, Clone)]
pub struct AuthRpc {
    /// File descriptor
    pub fd: i32,
    /// RPC argument buffer
    pub arg: Vec<u8>,
    /// RPC argument length
    pub narg: usize,
    _file: Option<Arc<File>>,
}

/// AuthGetkey callback type
pub type AuthGetkey = fn(key: &[u8]) -> i32;

// ============================================================================
// Wire Format Conversion
// ============================================================================

/// Convert wire format authenticator to Authenticator structure
/// 
/// Wire format:
/// - 1 byte: num (sequence number)
/// - CHALLEN bytes: chal (challenge)
/// - 4 bytes: id (little-endian u32)
pub fn conv_m2a(ap: &[u8], key: Option<&[u8]>) -> Result<Authenticator, AuthError> {
    let mut data: [u8; AUTHENTLEN] = ap.try_into().map_err(|_| AuthError::InvalidFormat)?;
    if let Some(key) = key {
        crate::auth::crypto::decrypt(key.try_into().map_err(|_| AuthError::InvalidFormat)?, &mut data);
    }
    Ok(Authenticator {
        num: data[0],
        chal: data[1..9].try_into().unwrap(),
        id: u32::from_le_bytes(data[9..].try_into().unwrap()),
    })
}

/// Convert Authenticator to wire format
pub fn conv_a2m(a: &Authenticator) -> Vec<u8> {
    let mut buf = vec![0u8; AUTHENTLEN];
    let mut p = 0;

    // Pack num
    buf[p] = a.num;
    p += 1;

    // Pack chal
    buf[p..p + CHALLEN].copy_from_slice(&a.chal);
    p += CHALLEN;

    // Pack id (little-endian)
    buf[p..p + 4].copy_from_slice(&a.id.to_le_bytes());

    buf
}

/// Parse AuthInfo from wire format
/// 
/// Wire format:
/// - 2 bytes: cuid length + cuid string
/// - 2 bytes: suid length + suid string
/// - 2 bytes: cap length + cap string
/// - 2 bytes: secret length + secret bytes
pub fn conv_m2ai(data: &[u8]) -> Result<AuthInfo, AuthError> {
    let mut ai = AuthInfo::new();
    let mut p = 0;

    // Parse cuid
    if p + 2 > data.len() {
        return Err(AuthError::InvalidFormat);
    }
    let cuid_len = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    if p + cuid_len > data.len() {
        return Err(AuthError::InvalidFormat);
    }
    ai.cuid = String::from_utf8_lossy(&data[p..p + cuid_len]).to_string();
    p += cuid_len;

    // Parse suid
    if p + 2 > data.len() {
        return Err(AuthError::InvalidFormat);
    }
    let suid_len = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    if p + suid_len > data.len() {
        return Err(AuthError::InvalidFormat);
    }
    ai.suid = String::from_utf8_lossy(&data[p..p + suid_len]).to_string();
    p += suid_len;

    // Parse cap
    if p + 2 > data.len() {
        return Err(AuthError::InvalidFormat);
    }
    let cap_len = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    if p + cap_len > data.len() {
        return Err(AuthError::InvalidFormat);
    }
    ai.cap = String::from_utf8_lossy(&data[p..p + cap_len]).to_string();
    p += cap_len;

    // Parse secret
    if p + 2 > data.len() {
        return Err(AuthError::InvalidFormat);
    }
    let secret_len = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    if p + secret_len != data.len() {
        return Err(AuthError::InvalidFormat);
    }
    ai.secret = data[p..p + secret_len].to_vec();
    ai.nsecret = secret_len;

    Ok(ai)
}

// ============================================================================
// AuthProxy Implementation
// ============================================================================

/// Authentication error types
#[derive(Debug, Clone, PartialEq)]
pub enum AuthError {
    IoError,
    BufferTooSmall,
    InvalidFormat,
    ProtocolError,
    NeedKey,
    BadKey,
    KeyNotFound,
    AuthFailed,
    Timeout,
    Unsupported,
    UnknownError,
}

impl core::fmt::Display for AuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AuthError::IoError => write!(f, "I/O error"),
            AuthError::BufferTooSmall => write!(f, "buffer too small"),
            AuthError::InvalidFormat => write!(f, "invalid format"),
            AuthError::ProtocolError => write!(f, "protocol error"),
            AuthError::NeedKey => write!(f, "need key"),
            AuthError::BadKey => write!(f, "bad key"),
            AuthError::KeyNotFound => write!(f, "key not found"),
            AuthError::AuthFailed => write!(f, "authentication failed"),
            AuthError::Timeout => write!(f, "authentication timeout"),
            AuthError::Unsupported => write!(f, "operation is unsupported on this host"),
            AuthError::UnknownError => write!(f, "unknown error"),
        }
    }
}

impl std::error::Error for AuthError {}

/// AuthProxy structure for managing authentication
pub struct AuthProxy {
    /// RPC connection to factotum
    rpc: Option<AuthRpc>,
    file: Option<File>,
    /// Getkey callback
    getkey: Option<Box<dyn Fn(&[u8]) -> i32>>,
    /// Last RPC result
    last_ret: AuthRpcRet,
}

// Manually impl Debug to skip getkey (which contains a non-Debug trait object)
impl core::fmt::Debug for AuthProxy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthProxy")
            .field("rpc", &self.rpc)
            .field("last_ret", &self.last_ret)
            .finish()
    }
}

impl AuthProxy {
    /// Create a new auth proxy
    pub fn new() -> Self {
        Self {
            rpc: None,
            file: None,
            getkey: None,
            last_ret: AuthRpcRet::ARok,
        }
    }

    /// Connect to factotum
    pub fn connect(&mut self, path: &str) -> Result<(), AuthError> {
        self.close();
        let file = open_rpc(path)?;
        self.rpc = auth_allocrpc(file.as_raw_fd());
        self.file = Some(file);
        Ok(())
    }

    /// Set the getkey callback
    pub fn set_getkey<F: Fn(&[u8]) -> i32>(&mut self, getkey: F)
    where
        F: 'static,
    {
        self.getkey = Some(Box::new(getkey));
    }

    /// Start authentication with given parameters
    pub fn start(&mut self, params: &str) -> Result<AuthRpcRet, AuthError> {
        self.call("start", params.as_bytes())
    }

    /// Read challenge from server
    pub fn read(&mut self) -> Result<AuthRpcRet, AuthError> {
        self.call("read", &[])
    }

    /// Write response to server
    pub fn write(&mut self, buf: &[u8]) -> Result<AuthRpcRet, AuthError> {
        self.call("write", buf)
    }

    pub fn reply(&self) -> &[u8] {
        self.rpc.as_ref().map_or(&[], |rpc| rpc.arg.as_slice())
    }

    fn call(&mut self, verb: &str, data: &[u8]) -> Result<AuthRpcRet, AuthError> {
        let rpc = self.rpc.as_mut().ok_or(AuthError::IoError)?;
        self.last_ret = AuthRpcRet::ARerror;
        self.last_ret = if self.getkey.is_some() {
            dorpc(rpc, verb, data, self.getkey.as_ref())?
        } else {
            auth_rpc(rpc, verb, data)?
        };
        Ok(self.last_ret)
    }

    /// Check if key is needed
    pub fn needkey(&self, _keyname: &str) -> Result<bool, AuthError> {
        Ok(matches!(self.last_ret, AuthRpcRet::ARneedkey | AuthRpcRet::ARbadkey))
    }

    /// Get authentication info
    pub fn get_info(&self) -> Result<AuthInfo, AuthError> {
        let mut rpc = self.rpc.clone().ok_or(AuthError::IoError)?;
        auth_getinfo(&mut rpc)
    }

    /// Get RPC result
    pub fn rpc_result(&self) -> AuthRpcRet {
        self.last_ret
    }

    /// Check if authentication is complete
    pub fn is_done(&self) -> bool {
        self.last_ret == AuthRpcRet::ARdone
    }

    /// Close the connection
    pub fn close(&mut self) {
        self.rpc = None;
        self.file = None;
        self.last_ret = AuthRpcRet::ARerror;
    }
}

impl Default for AuthProxy {
    fn default() -> Self {
        Self::new()
    }
}

/// Perform full authentication proxy
/// 
/// This is the main entry point for authentication proxy.
/// It connects to factotum, performs the challenge-response
/// protocol with the authentication server, and returns
/// the authentication info.
pub fn auth_proxy_full<F>(fd: i32, getkey: Option<F>, params: &str) -> Result<AuthInfo, AuthError>
where
    F: Fn(&[u8]) -> i32 + 'static,
{
    auth_proxy(fd, getkey, params)
}

/// Authenticate to a remote server using password
pub fn auth_userpasswd(user: &str, passwd: &str, dom: &str) -> Result<AuthInfo, AuthError> {
    if user.is_empty() || user.contains('\0') || passwd.contains('\0') || dom.contains('\0') {
        return Err(AuthError::InvalidFormat);
    }
    let domain = if dom.is_empty() { String::new() } else { format!(" dom='{}'", dom.replace('\'', "''")) };
    let mut auth = AuthProxy::new();
    auth.connect(FACTOTUM_RPC)?;
    if auth.start(&format!("proto=dp9ik role=login{domain}"))? != AuthRpcRet::ARok
        && auth.start(&format!("proto=p9sk1 role=login{domain}"))? != AuthRpcRet::ARok
    {
        return Err(AuthError::ProtocolError);
    }
    if auth.write(user.as_bytes())? != AuthRpcRet::ARok || auth.write(passwd.as_bytes())? != AuthRpcRet::ARok {
        return Err(AuthError::AuthFailed);
    }

    auth.get_info()
}

/// Free authentication info
pub fn auth_free_ai(ai: Option<AuthInfo>) {
    let _ = ai;
}

// ============================================================================
// Full auth_proxy Implementation (based on Plan 9 libauth)
// ============================================================================

/// Internal helper: perform RPC with key retry logic
/// 
/// This corresponds to Plan 9's dorpc() function.
fn dorpc<G>(rpc: &mut AuthRpc, verb: &str, data: &[u8], getkey: Option<&G>) -> Result<AuthRpcRet, AuthError>
where
    G: Fn(&[u8]) -> i32,
{
    loop {
        match auth_rpc(rpc, verb, data)? {
            AuthRpcRet::ARneedkey | AuthRpcRet::ARbadkey => {
                if let Some(gk) = getkey {
                    // Call getkey with the keyname from rpc.arg
                    if gk(&rpc.arg) < 0 {
                        return Err(AuthError::AuthFailed);
                    }
                } else {
                    return Err(AuthError::NeedKey);
                }
            }
            other => return Ok(other),
        }
    }
}

/// Perform RPC call to factotum
/// 
/// This corresponds to Plan 9's auth_rpc() function.
pub fn auth_rpc(rpc: &mut AuthRpc, verb: &str, data: &[u8]) -> Result<AuthRpcRet, AuthError> {
    rpc.arg.clear();
    rpc.narg = 0;
    if verb.is_empty() || !verb.bytes().all(|byte| byte.is_ascii_lowercase()) {
        return Err(AuthError::InvalidFormat);
    }
    if verb.len().saturating_add(data.len()).saturating_add(1) > AUTH_RPC_MAX {
        return Ok(AuthRpcRet::ARtoobig);
    }
    let mut request = Vec::with_capacity(verb.len() + 1 + data.len());
    request.extend_from_slice(verb.as_bytes());
    request.push(b' ');
    request.extend_from_slice(data);

    write_message(rpc.fd, &request)?;
    let mut response = [0; AUTH_RPC_MAX];
    let count = read_fd(rpc.fd, &mut response)?;
    let mut fields = response[..count].splitn(2, |byte| *byte == b' ');
    let status = match fields.next().unwrap_or_default() {
        b"ok" => AuthRpcRet::ARok,
        b"done" => AuthRpcRet::ARdone,
        b"phase" => AuthRpcRet::ARphase,
        b"needkey" => AuthRpcRet::ARneedkey,
        b"badkey" => AuthRpcRet::ARbadkey,
        b"error" => AuthRpcRet::ARerror,
        b"toosmall" => AuthRpcRet::ARtoosmall,
        _ => return Err(AuthError::ProtocolError),
    };
    rpc.arg.extend_from_slice(fields.next().unwrap_or_default());
    rpc.narg = rpc.arg.len();
    Ok(status)
}

fn write_message(fd: i32, data: &[u8]) -> Result<(), AuthError> {
    if data.is_empty() {
        return Ok(());
    }
    loop {
        let count = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if count == data.len() as isize {
            return Ok(());
        }
        if count >= 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(AuthError::IoError);
        }
    }
}

fn read_fd(fd: i32, data: &mut [u8]) -> Result<usize, AuthError> {
    loop {
        let count = unsafe { libc::read(fd, data.as_mut_ptr().cast(), data.len()) };
        if count > 0 {
            return Ok(count as usize);
        }
        if count == 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(AuthError::IoError);
        }
    }
}

/// Allocate an AuthRpc structure
pub fn auth_allocrpc(fd: i32) -> Option<AuthRpc> {
    (fd >= 0).then(|| AuthRpc {
        fd,
        arg: Vec::new(),
        narg: 0,
        _file: None,
    })
}

pub(super) fn open_local_rpc() -> Result<AuthRpc, AuthError> {
    let file = Arc::new(open_rpc(FACTOTUM_RPC)?);
    Ok(AuthRpc { fd: file.as_raw_fd(), arg: Vec::new(), narg: 0, _file: Some(file) })
}

/// Free an AuthRpc structure
pub fn auth_freerpc(rpc: AuthRpc) {
    // Just drop - Rust handles cleanup
    let _ = rpc;
}

/// Perform authentication proxy using existing RPC connection
/// 
/// This corresponds to Plan 9's fauth_proxy() function.
pub fn fauth_proxy<G>(fd: i32, rpc: &mut AuthRpc, getkey: Option<G>, params: &str) -> Result<AuthInfo, AuthError>
where
    G: Fn(&[u8]) -> i32,
{
    if fd < 0 || fd == rpc.fd {
        return Err(AuthError::IoError);
    }
    let mut buffer = [0; AUTH_RPC_MAX];
    
// Start authentication
    let ret = dorpc(rpc, "start", params.as_bytes(), getkey.as_ref())?;
    if ret != AuthRpcRet::ARok {
        return Err(AuthError::ProtocolError);
    }

    // Authentication loop
    loop {
        match dorpc(rpc, "read", &[], getkey.as_ref())? {
            AuthRpcRet::ARdone => {
                // Authentication complete
                break;
            }
            AuthRpcRet::ARok => {
                write_message(fd, &rpc.arg)?;
            }
            AuthRpcRet::ARphase => {
                let mut received = 0;
                loop {
                    match dorpc(rpc, "write", &buffer[..received], getkey.as_ref())? {
                        AuthRpcRet::ARok => break,
                        AuthRpcRet::ARtoosmall => {
                            let needed = std::str::from_utf8(&rpc.arg).ok()
                                .and_then(|size| size.parse::<usize>().ok())
                                .filter(|size| *size > received && *size <= AUTH_RPC_MAX - "write ".len())
                                .ok_or(AuthError::ProtocolError)?;
                            received += read_fd(fd, &mut buffer[received..needed])?;
                        }
                        _ => return Err(AuthError::ProtocolError),
                    }
                }
            }
            _ => {
                return Err(AuthError::ProtocolError);
            }
        }
    }
    
    // Get authentication info
    auth_getinfo(rpc)
}

/// Get authentication info from factotum
/// 
/// This corresponds to Plan 9's auth_getinfo() function.
pub fn auth_getinfo(rpc: &mut AuthRpc) -> Result<AuthInfo, AuthError> {
    if auth_rpc(rpc, "authinfo", &[])? != AuthRpcRet::ARok {
        return Err(AuthError::ProtocolError);
    }
    
    conv_m2ai(&rpc.arg[..rpc.narg])
}

/// Perform full authentication proxy
///
/// This corresponds to Plan 9's auth_proxy() function.
/// Opens /mnt/factotum/rpc, performs authentication, returns AuthInfo.
pub fn auth_proxy<G>(fd: i32, getkey: Option<G>, fmt: &str) -> Result<AuthInfo, AuthError>
where
    G: Fn(&[u8]) -> i32,
{
    let file = open_rpc(FACTOTUM_RPC)?;
    let mut rpc = auth_allocrpc(file.as_raw_fd()).ok_or(AuthError::IoError)?;
    fauth_proxy(fd, &mut rpc, getkey, fmt)
}

/// Get key from factotum by name
pub fn auth_getkey(name: &[u8]) -> i32 {
    let Ok(parameters) = std::str::from_utf8(name) else { return -1 };
    if parameters.is_empty() || parameters.contains('\0') {
        return -1;
    }
    match std::process::Command::new("/boot/factotum").args(["-g", parameters]).status() {
        Ok(status) if status.success() => 0,
        _ => -1,
    }
}

// ============================================================================
// Factotum File Descriptor Integration
// ============================================================================

/// Factotum file descriptor types
/// Represents different ways to connect to factotum
pub enum FactotumFd {
    /// Standard file descriptor (from open syscall)
    StdFd(i32),
    /// VFS channel reference
    VfsChannel {
        /// Channel path (e.g., "/mnt/factotum/rpc")
        path: String,
        /// Channel reference
        channel: Option<Box<dyn FactotumChannel>>,
    },
    /// RPC connection directly
    RpcConnection(RpcConnection),
}

/// Trait for factotum channel implementations
pub trait FactotumChannel: Send + Sync {
    /// Read data from channel
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, AuthError>;
    /// Write data to channel
    fn write(&mut self, buf: &[u8]) -> Result<usize, AuthError>;
    /// Close the channel
    fn close(self: Box<Self>) -> Result<(), AuthError>;
}

/// RPC connection wrapper for factotum
#[derive(Debug, Clone)]
pub struct RpcConnection {
    /// Connection endpoint
    pub endpoint: String,
    /// Is connected
    pub connected: bool,
    file: Option<std::sync::Arc<File>>,
}

impl RpcConnection {
    /// Create a new RPC connection
    pub fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            connected: false,
            file: None,
        }
    }

    /// Connect to the endpoint
    pub fn connect(&mut self) -> Result<(), AuthError> {
        self.file = None;
        self.connected = false;
        self.file = Some(std::sync::Arc::new(open_rpc(&self.endpoint)?));
        self.connected = true;
        Ok(())
    }

    /// Check if connected
    pub fn is_connected(&self) -> bool {
        self.connected
    }
}

/// Connect to factotum service
/// 
/// This function attempts to connect to factotum through multiple methods:
/// 1. Try opening /mnt/factotum/rpc (standard Plan 9 auth service)
/// 2. Try opening /srv/factotum (alternative service mount)
/// 3. Try creating a new RPC connection if above methods fail
pub fn factotum_connect() -> Result<FactotumFd, AuthError> {
    factotum_connect_path(FACTOTUM_RPC)
}

/// Connect to factotum with specific path
pub fn factotum_connect_path(path: &str) -> Result<FactotumFd, AuthError> {
    Ok(FactotumFd::StdFd(open_rpc(path)?.into_raw_fd()))
}

/// Open factotum RPC connection and return file descriptor
/// 
/// This is a convenience wrapper that returns a raw fd for compatibility
/// with the existing auth_proxy implementation.
pub fn open_factotum_rpc() -> Result<i32, AuthError> {
    Ok(open_rpc(FACTOTUM_RPC)?.into_raw_fd())
}

/// Get fd from FactotumFd
pub fn factotum_fd_num(fd: &FactotumFd) -> i32 {
    match fd {
        FactotumFd::StdFd(n) => *n,
        FactotumFd::VfsChannel { .. } => -1,
        FactotumFd::RpcConnection(rpc) => rpc.file.as_ref().map_or(-1, |file| file.as_raw_fd()),
    }
}

/// Check if factotum is available
pub fn factotum_available() -> bool {
    open_rpc(FACTOTUM_RPC).is_ok()
}

/// Close a factotum fd
pub fn factotum_close(fd: FactotumFd) -> Result<(), AuthError> {
    match fd {
        FactotumFd::StdFd(n) => {
            if n < 0 || unsafe { libc::close(n) } != 0 {
                return Err(AuthError::IoError);
            }
            Ok(())
        }
        FactotumFd::VfsChannel { path: _, channel } => {
            if let Some(ch) = channel {
                ch.close()?;
            }
            Ok(())
        }
        FactotumFd::RpcConnection(_) => {
            // RPC connections are typically dropped
            Ok(())
        }
    }
}

/// Perform authentication using factotum
/// 
/// This is the main entry point for authentication via factotum.
/// It connects to factotum, performs the authentication protocol,
/// and returns authentication information.
pub fn auth_via_factotum(params: &str) -> Result<AuthInfo, AuthError> {
    let mut proxy = AuthProxy::new();
    proxy.connect(FACTOTUM_RPC)?;
    if proxy.start(params)? != AuthRpcRet::ARok || proxy.read()? != AuthRpcRet::ARdone {
        return Err(AuthError::ProtocolError);
    }
    proxy.get_info()
}

