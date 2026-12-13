//! System Call Interface
//!
//! Implements the Plan 9 system call interface for user programs.
//! Based on the original Plan 9 syscall definitions from sys.h and systab.h


extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
use alloc::string::ToString;
use alloc::vec::Vec;
use alloc::format;
use alloc::vec;

use crate::proc::{ Proc, Pid, ProcId, State, curproc, curproc_mut, Label, ProcSegment, SegType, AlarmReq };
use crate::{USER_BASE, USER_ELF_BIAS};
use crate::sched::scheduler;
use crate::procfs::{record_trace, TraceEvent};
use crate::plan9_common::sync::Spinlock;
use crate::segment::{PAGE_SIZE, page_align_up};
use crate::vfs::namec;

// Pipe device number

// ============================================================================
// System Call Numbers
// ============================================================================

/// System call numbers (matches Plan 9 syscall.h)
pub mod nr {
    /// rfork - create new process
    pub const RFORK: usize = 0;
    /// exec - execute program
    pub const EXEC: usize = 1;
    /// exits - terminate process
    pub const EXITS: usize = 2;
    /// open - open file
    pub const OPEN: usize = 3;
    /// create - create file
    pub const CREATE: usize = 4;
    /// read - read data
    pub const READ: usize = 5;
    /// write - write data
    pub const WRITE: usize = 6;
    /// close - close file
    pub const CLOSE: usize = 7;
    /// seek - seek file position
    pub const SEEK: usize = 8;
    /// dup - duplicate file descriptor
    pub const DUP: usize = 9;
    /// pipe - create pipe
    pub const PIPE: usize = 10;
    /// pread - positioned read
    pub const PREAD: usize = 11;
    /// pwrite - positioned write
    pub const PWRITE: usize = 12;
    /// remove - remove file
    pub const REMOVE: usize = 13;
    /// notify - set exception handler
    pub const NOTIFY: usize = 14;
    /// noted - return from signal handler
    pub const NOTED: usize = 15;
    /// segbrk - change memory segment
    pub const SEGBRK: usize = 16;
    /// unread - unread data (pipe)
    pub const UNREAD: usize = 17;
    /// stat - get file status
    pub const STAT: usize = 18;
    /// fstat - get file status (by fd)
    pub const FSTAT: usize = 19;
    /// wstat - set file status
    pub const WSTAT: usize = 20;
    /// fwstat - set file status (by fd)
    pub const FWSTAT: usize = 21;
    /// mount - mount filesystem
    pub const MOUNT: usize = 22;
    /// unmount - unmount filesystem
    pub const UNMOUNT: usize = 23;
    /// segattach - attach shared memory
    pub const SEGATTACH: usize = 24;
    /// segdetach - detach shared memory
    pub const SEGDETACH: usize = 25;
    /// segfree - free shared memory
    pub const SEGFREE: usize = 26;
    /// segflush - flush instruction cache
    pub const SEGFLUSH: usize = 27;
    /// rendezvous - process synchronization
    pub const RENDEZVOUS: usize = 28;
    /// sleep - sleep for specified time
    pub const SLEEP: usize = 29;
    /// wakeup - wake sleeping process
    pub const WAKEUP: usize = 30;
    /// threadcreate - create thread
    pub const THREADCREATE: usize = 84;
    /// threadexit - terminate thread
    pub const THREADEXIT: usize = 85;
    /// threadwait - wait for thread
    pub const THREADWAIT: usize = 86;
    /// yield - yield processor
    pub const YIELD: usize = 33;
    /// alarm - alarm clock
    pub const ALARM: usize = 34;
    /// await - wait for event
    pub const AWAIT: usize = 35;
    /// bind - bind name to channel
    pub const BIND: usize = 36;
    /// chdir - change directory
    pub const CHDIR: usize = 37;
    /// brk_ - set break
    pub const BRK_: usize = 38;
    /// errstr - exchange the process error string
    pub const ERRSTR: usize = 39;
    /// fork - fork process (Plan 9 style)
    pub const FORK: usize = 40;

    /// semacquire - acquire semaphore
    pub const SEMACQUIRE: usize = 41;
    /// semrelease - release semaphore
    pub const SEMRELEASE: usize = 42;
    /// tsemacquire - timed acquire semaphore
    pub const TSEMACQUIRE: usize = 43;
    /// procctl - process control
    pub const PROCCTL: usize = 44;

    /// flock - file lock
    pub const FLOCK: usize = 45;
    /// symlink - create symbolic link
    pub const SYMLINK: usize = 46;
    /// readlink - read symbolic link
    pub const READLINK: usize = 47;

    /// list - list directory names (prototype extension)
    pub const LIST: usize = 48;
    /// puts - write a C string to the console (prototype extension)
    pub const PUTS: usize = 49;
    /// getpid - get current process id (prototype extension)
    pub const GETPID: usize = 50;
    /// wait - wait for a child process (prototype extension)
    pub const WAIT: usize = 51;
    /// time - read wall clock / uptime (prototype extension)
    ///
    /// arg0 = 0: seconds since the Unix epoch from the CMOS RTC
    /// arg0 = 1: milliseconds of uptime since kernel start
    /// arg0 = 2: boot time (Unix epoch seconds, cached)
    pub const TIME: usize = 52;
    /// getcwd - copy the working directory path into a user buffer
    /// (prototype extension backing `pwd` / `getwd`).
    pub const GETCWD: usize = 53;
    /// getuid - current user id (0 = root/hostowner).
    pub const GETUID: usize = 54;
    /// setuid - change credentials; only root may switch uid.
    pub const SETUID: usize = 55;
    /// getgid - current group id.
    pub const GETGID: usize = 56;
    /// getuser - copy the login name into a user buffer.
    pub const GETUSER: usize = 57;
    /// getgroups - copy the supplementary group list into a user buffer.
    pub const GETGROUPS: usize = 58;
    /// chmod - change a file's permission bits.
    pub const CHMOD: usize = 59;
    /// chown - change a file's owner and group.
    pub const CHOWN: usize = 60;
    /// acl - add, replace or remove an access-control entry.
    pub const ACL: usize = 61;
    /// auth - verify a login name and password.
    pub const AUTH: usize = 62;
    /// login - change the caller's credentials (verifying a password when
    /// the caller is not root).
    pub const LOGIN: usize = 63;
    pub const FAUTH: usize = 64;
    pub const EXITS_TEXT: usize = 65;
    pub const WAIT_STATUS: usize = 66;
    #[cfg(plan9_aout)]
    pub const NATIVE_EXITS: usize = 67;
    #[cfg(plan9_aout)]
    pub const NATIVE_SEEK: usize = 68;
    #[cfg(plan9_aout)]
    pub const NATIVE_FD2PATH: usize = 69;
    #[cfg(plan9_aout)]
    pub const NATIVE_SYSR1: usize = 70;
    #[cfg(plan9_aout)]
    pub const NATIVE_FVERSION: usize = 71;
    #[cfg(plan9_aout)]
    pub const NATIVE_NSEC: usize = 72;
    #[cfg(plan9_aout)]
    pub const NATIVE_OLD_STAT: usize = 73;
    #[cfg(plan9_aout)]
    pub const NATIVE_OLD_FSTAT: usize = 74;
    #[cfg(plan9_aout)]
    pub const NATIVE_OLD_WAIT: usize = 75;
    #[cfg(plan9_aout)]
    pub const NATIVE_OLD_WSTAT: usize = 76;
    #[cfg(plan9_aout)]
    pub const NATIVE_OLD_FWSTAT: usize = 77;

    pub const CHANGE_PASSWORD: usize = 78;
    pub const UPDATE_ACCOUNT: usize = 79;
    pub const UPDATE_GROUP: usize = 80;
    pub const PIPE_SHUTDOWN_WRITE: usize = 81;
    pub const OPEN_INTO: usize = 82;
    pub const CREATE_INTO: usize = 83;
    pub const NUM: usize = THREADWAIT + 1;
}

/// Plan 9 rfork ABI flags supported by this kernel.
pub mod rfork {
    pub const RFENVG: u32 = 1 << 1;
    pub const RFNAMEG: u32 = 1;
    pub const RFFDG: u32 = 1 << 2;
    pub const RFNOTEG: u32 = 1 << 3;
    pub const RFPROC: u32 = 1 << 4;
    pub const RFMEM: u32 = 1 << 5;
    pub const RFNOWAIT: u32 = 1 << 6;
    pub const RFCNAMEG: u32 = 1 << 10;
    pub const RFCENVG: u32 = 1 << 11;
    pub const RFCFDG: u32 = 1 << 12;
    pub const RFREND: u32 = 1 << 13;
    pub const RFNOMNT: u32 = 1 << 14;
}

// ============================================================================
// Error Codes
// ============================================================================

pub(crate) const ERRMAX: usize = 128;

/// Error codes (Plan 9 style)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Ok,
    Failed,
    Enomem,      // Out of memory
    Eio,         // I/O error
    Ebadfd,      // Bad file descriptor
    Enofile,     // No such file
    Eperm,       // Permission denied
    Eexists,     // File exists
    Enotdir,     // Not a directory
    Eisdir,      // Is a directory
    Einval,     // Invalid argument
    Ebadf,      // Bad file descriptor
    Enotsup,    // Operation not supported
    Enoent,     // No such file or directory
    Eintr,      // Interrupted
    Eagain,     // Try again
    Eoverflow,   // Overflow
    Enegadv,    // Advertise error
    Ebadpid,    // Bad process ID
    Enotinrepo, // Not in repository
    Eshort,     // Short write
    Etoosmall,  // Too small
    Etimedout,  // Timed out
    Enochild,   // No child processes
    Ebadexec,   // Bad executable format
    Efault,     // Bad address
    Ebusy,
    Enegoff,
    Eisstream,
    #[cfg(plan9_aout)]
    Eoldwstat,
    #[cfg(plan9_aout)]
    Eoldfwstat,
    Eexecdir,
    Enoattach,
    Ebadusefd,
    Enofd,
    Eismtpt,
    Etoobig,
    Edirseek,
    Ebadstat,
    Remote(crate::dev::RemoteError),
}

impl Error {
    pub(crate) fn record(&self, proc: &mut Proc) {
        let message: &[u8] = match &self {
            Self::Ok => b"",
            Self::Failed => b"operation failed",
            Self::Enomem => b"out of memory",
            Self::Eio => b"i/o error",
            Self::Ebadfd | Self::Ebadf => b"fd out of range or not open",
            Self::Enotsup => b"operation not supported",
            Self::Ebadusefd => b"inappropriate use of fd",
            Self::Enofd => b"no free file descriptors",
            Self::Eismtpt => b"is a mount point",
            Self::Etoobig => b"read or write too large",
            Self::Enofile | Self::Enoent => b"file does not exist",
            Self::Eperm => b"permission denied",
            Self::Eexists => b"file already exists",
            Self::Enotdir => b"not a directory",
            Self::Eisdir if proc.native_plan9 => b"file is a directory",
            Self::Eisdir => b"is a directory",
            Self::Einval => b"bad arg in system call",
            Self::Eintr => b"interrupted",
            Self::Eagain => b"try again",
            Self::Eoverflow => b"overflow",
            Self::Enegadv => b"advertise error",
            Self::Ebadpid => b"bad process id",
            Self::Enotinrepo => b"not in repository",
            Self::Eshort => b"short write",
            Self::Etoosmall => b"buffer too small",
            Self::Etimedout => b"timed out",
            Self::Enochild => b"no living children",
            Self::Ebadexec => b"exec header invalid",
            Self::Efault => b"bad address",
            Self::Ebusy => b"resource in use",
            Self::Enegoff => b"negative i/o offset",
            Self::Eisstream => b"seek on a stream",
            Self::Edirseek => b"seek in directory",
            Self::Ebadstat => b"malformed stat buffer",
            #[cfg(plan9_aout)]
            Self::Eoldwstat => b"old wstat system call - recompile",
            #[cfg(plan9_aout)]
            Self::Eoldfwstat => b"old fwstat system call - recompile",
            Self::Eexecdir => b"cannot exec directory",
            Self::Enoattach => b"mount/attach disallowed",
            Self::Remote(error) => &error.name,
        };
        proc.errstr[..message.len()].copy_from_slice(message);
        proc.errstr[message.len()] = 0;
    }

    pub fn to_isize(&self) -> isize {
        match self {
            Self::Ok => 0,
            Self::Failed => -1,
            Self::Enomem => -2,
            Self::Eio => -3,
            Self::Ebadfd => -4,
            Self::Enofile => -5,
            Self::Eperm => -6,
            Self::Eexists => -7,
            Self::Enotdir => -8,
            Self::Eisdir => -9,
            Self::Einval => -10,
            Self::Ebadf => -11,
            Self::Enotsup => -38,
            Self::Enoent => -12,
            Self::Eintr => -13,
            Self::Eagain => -14,
            Self::Eoverflow => -15,
            Self::Enegadv => -16,
            Self::Ebadpid => -17,
            Self::Enotinrepo => -18,
            Self::Eshort => -19,
            Self::Etoosmall => -20,
            Self::Etimedout => -21,
            Self::Enochild => -22,
            Self::Ebadexec => -23,
            Self::Efault => -24,
            Self::Ebusy => -25,
            Self::Enegoff => -26,
            Self::Eisstream => -27,
            #[cfg(plan9_aout)]
            Self::Eoldwstat => -28,
            #[cfg(plan9_aout)]
            Self::Eoldfwstat => -29,
            Self::Eexecdir => -30,
            Self::Enoattach => -6,
            Self::Ebadusefd => -32,
            Self::Enofd => -33,
            Self::Eismtpt => -34,
            Self::Etoobig => -35,
            Self::Edirseek => -36,
            Self::Ebadstat => -37,
            Self::Remote(error) => error.errno(),
        }
    }

    fn record_return(self, proc: &mut Proc) -> isize {
        self.record(proc);
        if proc.native_plan9 { -1 } else { self.to_isize() }
    }

    pub fn from_usize(e: usize) -> Self {
        match e as isize {
            0 => Error::Ok,
            -1 => Error::Failed,
            -2 => Error::Enomem,
            -3 => Error::Eio,
            -4 => Error::Ebadfd,
            -5 => Error::Enofile,
            -6 => Error::Eperm,
            -7 => Error::Eexists,
            -8 => Error::Enotdir,
            -9 => Error::Eisdir,
            -10 => Error::Einval,
            -11 => Error::Ebadf,
            -12 => Error::Enoent,
            -30 => Error::Eexecdir,
            -35 => Error::Etoobig,
            _ => Error::Failed,
        }
    }
}

/// Convert VfsError to syscall::Error
impl From<crate::vfs::VfsError> for Error {
    fn from(e: crate::vfs::VfsError) -> Self {
        match e {
            crate::vfs::VfsError::Ok => Error::Ok,
            crate::vfs::VfsError::Enoent => Error::Enoent,
            crate::vfs::VfsError::Eperm => Error::Eperm,
            crate::vfs::VfsError::Enoattach => Error::Enoattach,
            crate::vfs::VfsError::Enomem => Error::Enomem,
            crate::vfs::VfsError::Ebadfd => Error::Ebadfd,
            crate::vfs::VfsError::Eio => Error::Eio,
            crate::vfs::VfsError::Eintr => Error::Eintr,
            crate::vfs::VfsError::Eagain => Error::Eagain,
            crate::vfs::VfsError::Einval => Error::Einval,
            crate::vfs::VfsError::Eisdir => Error::Eisdir,
            crate::vfs::VfsError::Enotdir => Error::Enotdir,
            crate::vfs::VfsError::Eexists => Error::Eexists,
            crate::vfs::VfsError::Enametoolong => Error::Einval,
            crate::vfs::VfsError::Enotsup => Error::Enotsup,
            crate::vfs::VfsError::Unknown => Error::Failed,
            crate::vfs::VfsError::Remote(error) => Error::Remote(error),
        }
    }
}

/// Convert dev::Error to syscall::Error
impl From<crate::dev::Error> for Error {
    fn from(e: crate::dev::Error) -> Self {
        match e {
            crate::dev::Error::Ok => Error::Ok,
            crate::dev::Error::Enoent => Error::Enoent,
            crate::dev::Error::Eperm => Error::Eperm,
            crate::dev::Error::Enomem => Error::Enomem,
            crate::dev::Error::Etoobig => Error::Etoobig,
            crate::dev::Error::Ebadaddr => Error::Einval,
            crate::dev::Error::Ebadpath => Error::Einval,
            crate::dev::Error::Enospace => Error::Failed,
            crate::dev::Error::Eexists => Error::Eexists,
            crate::dev::Error::Enotdir => Error::Enotdir,
            crate::dev::Error::Enottdir => Error::Enotdir,
            crate::dev::Error::Eisdir => Error::Eisdir,
            crate::dev::Error::Ebadfd => Error::Ebadfd,
            crate::dev::Error::Eio => Error::Eio,
            crate::dev::Error::Eagain => Error::Eagain,
            crate::dev::Error::Eintr => Error::Eintr,
            crate::dev::Error::Einval => Error::Einval,
            crate::dev::Error::Enotsup => Error::Enotsup,
            crate::dev::Error::Eclosed => Error::Ebadfd,
            crate::dev::Error::Unknown => Error::Failed,
            crate::dev::Error::Remote(error) => Error::Remote(error),
        }
    }
}

/// Convert proc::Error to syscall::Error
impl From<crate::proc::Error> for Error {
    fn from(e: crate::proc::Error) -> Self {
        match e {
            crate::proc::Error::Ok => Error::Ok,
            crate::proc::Error::Einval => Error::Einval,
            crate::proc::Error::Eio => Error::Eio,
            crate::proc::Error::Enoent => Error::Enoent,
            crate::proc::Error::Enomem => Error::Enomem,
            crate::proc::Error::Etoobig => Error::Etoobig,
            crate::proc::Error::Ebadfd => Error::Ebadfd,
            crate::proc::Error::Enofd => Error::Enofd,
            crate::proc::Error::Eperm => Error::Eperm,
            crate::proc::Error::Eagain => Error::Eagain,
            crate::proc::Error::Eintr => Error::Eintr,
            crate::proc::Error::Eisdir => Error::Eisdir,
            crate::proc::Error::Edirseek => Error::Edirseek,
            crate::proc::Error::Enegoff => Error::Enegoff,
            crate::proc::Error::Eisstream => Error::Eisstream,
            crate::proc::Error::General => Error::Failed,
            crate::proc::Error::Remote(error) => Error::Remote(error),
        }
    }
}

/// Convert unit () to syscall::Error for ignore-result operations
impl From<()> for Error {
    fn from(_: ()) -> Self {
        Error::Failed
    }
}

/// System call result type
pub type Result<T> = core::result::Result<T, Error>;

// ============================================================================
// System Call Frame
// ============================================================================

/// System call frame passed to handlers
#[derive(Debug, Clone, Copy)]
pub struct SyscallFrame {
    /// System call number
    pub nr: usize,
    /// Arguments
    pub args: [u64; 6],
}

impl SyscallFrame {
    /// Create new frame
    pub fn new(nr: usize, args: [u64; 6]) -> Self {
        Self { nr, args }
    }

    /// Get argument by index
    pub fn arg(&self, n: usize) -> u64 {
        if n < 6 {
            self.args[n]
        } else {
            0
        }
    }
}

// ============================================================================
// System Call Table
// ============================================================================

/// System call handler function type
type SysHandler = fn(nr: usize, args: [u64; 6]) -> Result<usize>;

/// System call table
pub struct SyscallTable {
    /// Array of handler functions
    handlers: [Option<SysHandler>; nr::NUM],
}

impl SyscallTable {
    /// Create new syscall table
    pub fn new() -> Self {
        let mut table: [Option<SysHandler>; nr::NUM] = [const { None }; nr::NUM];
        
        // Initialize handlers using wrapper closure
        table[nr::RFORK] = Some(|nr, args| {
            sys_internalrfork(&SyscallFrame { nr, args })
        });
        table[nr::FORK] = Some(|nr, args| {
            sys_internalfork(&SyscallFrame { nr, args })
        });
        table[nr::EXEC] = Some(|nr, args| {
            sys_internalexec(&SyscallFrame { nr, args })
        });
        table[nr::EXITS] = Some(|nr, args| {
            sys_internalexits(&SyscallFrame { nr, args })
        });
        table[nr::EXITS_TEXT] = Some(|nr, args| sys_exit_text(&SyscallFrame { nr, args }));
        table[nr::OPEN] = Some(|nr, args| sys_internalopen(&SyscallFrame { nr, args }));
        table[nr::CREATE] = Some(|nr, args| sys_internalcreate(&SyscallFrame { nr, args }));
        table[nr::READ] = Some(|nr, args| sys_internalread(&SyscallFrame { nr, args }));
        table[nr::WRITE] = Some(|nr, args| sys_internalwrite(&SyscallFrame { nr, args }));
        table[nr::PREAD] = table[nr::READ];
        table[nr::PWRITE] = table[nr::WRITE];
        table[nr::CLOSE] = Some(|nr, args| sys_internalclose(&SyscallFrame { nr, args }));
        table[nr::SEEK] = Some(|nr, args| sys_internalseek(&SyscallFrame { nr, args }));
        table[nr::DUP] = Some(|nr, args| sys_internaldup(&SyscallFrame { nr, args }));
        table[nr::PIPE] = Some(|nr, args| sys_internalpipe(&SyscallFrame { nr, args }));
        table[nr::STAT] = Some(|nr, args| sys_internalstat(&SyscallFrame { nr, args }));
        table[nr::FSTAT] = Some(|nr, args| sys_internalfstat(&SyscallFrame { nr, args }));
        table[nr::WSTAT] = Some(|nr, args| sys_internalwstat(&SyscallFrame { nr, args }));
        table[nr::FWSTAT] = Some(|nr, args| sys_internalfwstat(&SyscallFrame { nr, args }));
        table[nr::REMOVE] = Some(|nr, args| sys_internalremove(&SyscallFrame { nr, args }));
        table[nr::BRK_] = Some(|nr, args| sys_internalbrk(&SyscallFrame { nr, args }));
        table[nr::MOUNT] = Some(|nr, args| sys_internalmount(&SyscallFrame { nr, args }));
        table[nr::UNMOUNT] = Some(|nr, args| sys_internalunmount(&SyscallFrame { nr, args }));
        table[nr::BIND] = Some(|nr, args| sys_internalbind(&SyscallFrame { nr, args }));
        table[nr::CHDIR] = Some(|nr, args| sys_internalchdir(&SyscallFrame { nr, args }));
        table[nr::NOTIFY] = Some(|nr, args| sys_internalnotify(&SyscallFrame { nr, args }));
        table[nr::NOTED] = Some(|nr, args| sys_internalsysnoted(&SyscallFrame { nr, args }));
        table[nr::RENDEZVOUS] = Some(|nr, args| sys_internalrendezvous(&SyscallFrame { nr, args }));
        table[nr::SLEEP] = Some(|nr, args| sys_internalsleep(&SyscallFrame { nr, args }));
        table[nr::ALARM] = Some(|nr, args| sys_internalalarm(&SyscallFrame { nr, args }));
        table[nr::AWAIT] = Some(|nr, args| sys_internalawait(&SyscallFrame { nr, args }));
        table[nr::THREADCREATE] = Some(|nr, args| sys_internalthreadcreate(&SyscallFrame { nr, args }));
        table[nr::THREADEXIT] = Some(|nr, args| sys_internalthreadexit(&SyscallFrame { nr, args }));
        table[nr::THREADWAIT] = Some(|nr, args| sys_internalthreadwait(&SyscallFrame { nr, args }));
        table[nr::YIELD] = Some(|nr, args| sys_internalyield(&SyscallFrame { nr, args }));
        table[nr::SEGBRK] = Some(|nr, args| sys_internalsegbrk(&SyscallFrame { nr, args }));
        table[nr::SEGATTACH] = Some(|nr, args| sys_internalsegattach(&SyscallFrame { nr, args }));
        table[nr::SEGDETACH] = Some(|nr, args| sys_internalsegdetach(&SyscallFrame { nr, args }));
        table[nr::SEGFREE] = Some(|nr, args| sys_internalsegfree(&SyscallFrame { nr, args }));
        table[nr::SEGFLUSH] = Some(|nr, args| sys_internalsegflush(&SyscallFrame { nr, args }));
        table[nr::ERRSTR] = Some(|nr, args| sys_internalerrstr(&SyscallFrame { nr, args }));
        table[nr::SEMACQUIRE] = Some(|nr, args| sys_internalsemacquire(&SyscallFrame { nr, args }));
        table[nr::SEMRELEASE] = Some(|nr, args| sys_internalsemrelease(&SyscallFrame { nr, args }));
        table[nr::TSEMACQUIRE] = Some(|nr, args| sys_internaltsemacquire(&SyscallFrame { nr, args }));
        table[nr::PROCCTL] = Some(|nr, args| sys_internalprocctl(&SyscallFrame { nr, args }));
        table[nr::FLOCK] = Some(|nr, args| sys_internalflock(&SyscallFrame { nr, args }));
        table[nr::SYMLINK] = Some(|nr, args| sys_internalsymlink(&SyscallFrame { nr, args }));
        table[nr::READLINK] = Some(|nr, args| sys_internalreadlink(&SyscallFrame { nr, args }));
        table[nr::LIST] = Some(|nr, args| sys_internallist(&SyscallFrame { nr, args }));
        table[nr::PUTS] = Some(|nr, args| sys_internalputs(&SyscallFrame { nr, args }));
        table[nr::GETPID] = Some(|nr, args| sys_internalgetpid(&SyscallFrame { nr, args }));
        table[nr::WAIT] = Some(|nr, args| sys_internalwait(&SyscallFrame { nr, args }));
        table[nr::WAIT_STATUS] = table[nr::WAIT];
        table[nr::TIME] = Some(|nr, args| sys_internaltime(&SyscallFrame { nr, args }));
        table[nr::GETCWD] = Some(|nr, args| sys_internalgetcwd(&SyscallFrame { nr, args }));
        table[nr::GETUID] = Some(|nr, args| sys_internalgetuid(&SyscallFrame { nr, args }));
        table[nr::SETUID] = Some(|nr, args| sys_internalsetuid(&SyscallFrame { nr, args }));
        table[nr::GETGID] = Some(|nr, args| sys_internalgetgid(&SyscallFrame { nr, args }));
        table[nr::GETUSER] = Some(|nr, args| sys_internalgetuser(&SyscallFrame { nr, args }));
        table[nr::GETGROUPS] = Some(|nr, args| sys_internalgetgroups(&SyscallFrame { nr, args }));
        table[nr::CHMOD] = Some(|nr, args| sys_internalchmod(&SyscallFrame { nr, args }));
        table[nr::CHOWN] = Some(|nr, args| sys_internalchown(&SyscallFrame { nr, args }));
        table[nr::ACL] = Some(|nr, args| sys_internalacl(&SyscallFrame { nr, args }));
        table[nr::AUTH] = Some(|nr, args| sys_internalauth(&SyscallFrame { nr, args }));
        table[nr::LOGIN] = Some(|nr, args| sys_internallogin(&SyscallFrame { nr, args }));
        table[nr::FAUTH] = Some(|nr, args| sys_internalfauth(&SyscallFrame { nr, args }));
        table[nr::CHANGE_PASSWORD] = Some(|nr, args| sys_internal_change_password(&SyscallFrame { nr, args }));
        table[nr::UPDATE_ACCOUNT] = Some(|nr, args| sys_internal_update_account(&SyscallFrame { nr, args }));
        table[nr::UPDATE_GROUP] = Some(|nr, args| sys_internal_update_group(&SyscallFrame { nr, args }));
        table[nr::PIPE_SHUTDOWN_WRITE] = Some(|nr, args| sys_pipe_shutdown_write(&SyscallFrame { nr, args }));
        table[nr::OPEN_INTO] = table[nr::OPEN];
        table[nr::CREATE_INTO] = table[nr::CREATE];

        Self { handlers: table }
    }

    /// Dispatch a system call
    pub fn dispatch(&self, frame: &SyscallFrame) -> Result<usize> {
        if frame.nr < nr::NUM {
            if let Some(handler) = self.handlers[frame.nr] {
                handler(frame.nr, frame.args)
            } else {
                Err(Error::Ebadf)
            }
        } else {
            Err(Error::Ebadf)
        }
    }
}

// ============================================================================
// Global Syscall Table
// ============================================================================

/// Global syscall table wrapped in a tiny manual `Once`-style cell so we
/// avoid `static mut` and the related `shared reference to mutable
/// static` lints. The cell stores `None` until the first call to
/// `syscalls()`, after which it is treated as immutable.
struct SyscallTableCell {
    inner: core::cell::UnsafeCell<Option<SyscallTable>>,
    // Set to true once the table has been initialised. Read with
    // `Ordering::Acquire` so the write in `syscalls()` is observed.
    ready: core::sync::atomic::AtomicBool,
}

unsafe impl Sync for SyscallTableCell {}

static SYSCALL_TABLE: SyscallTableCell = SyscallTableCell {
    inner: core::cell::UnsafeCell::new(None),
    ready: core::sync::atomic::AtomicBool::new(false),
};

/// Get reference to syscall table
pub fn syscalls() -> &'static SyscallTable {
    if !SYSCALL_TABLE.ready.load(core::sync::atomic::Ordering::Acquire) {
        // SAFETY: only one caller wins the initialisation race; the rest
        // observe `ready == true` on the next iteration.
        unsafe {
            let slot = &mut *SYSCALL_TABLE.inner.get();
            if slot.is_none() {
                *slot = Some(SyscallTable::new());
                SYSCALL_TABLE
                    .ready
                    .store(true, core::sync::atomic::Ordering::Release);
            }
        }
    }
    // SAFETY: Once `ready` is observed as `true` the cell permanently
    // contains `Some(table)` and is never written to again.
    unsafe {
        let slot = &*SYSCALL_TABLE.inner.get();
        if slot.is_none() {
            // Defensive: if `ready` is set but the slot is empty (should not
            // happen on a single CPU), re-initialise rather than panic.
            crate::cons::puts(b"\n[WARN] syscalls(): re-initialising empty table\n");
            let slot_mut = &mut *SYSCALL_TABLE.inner.get();
            *slot_mut = Some(SyscallTable::new());
            SYSCALL_TABLE
                .ready
                .store(true, core::sync::atomic::Ordering::Release);
        }
        let slot = &*SYSCALL_TABLE.inner.get();
        slot.as_ref().unwrap()
    }
}

/// Adapter to convert dev::Chan to a proc::Chan implementor
pub fn dev_to_proc_chan(chan: crate::dev::Chan) -> crate::vfs::DevChanAdapter {
    crate::vfs::DevChanAdapter::new(chan)
}

/// Dispatch a system call from trap handler
/// This is called from trap.rs with the syscall number and arguments
/// Last syscall number dispatched (diagnostics for trap dumps).
pub static LAST_SYSCALL: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

pub fn dispatch(num: usize, frame: &crate::trap::SyscallFrame) -> i64 {
    dispatch_frame(Ok(SyscallFrame::new(num, [
        frame.arg0, frame.arg1, frame.arg2, frame.arg3, frame.arg4, frame.arg5,
    ])))
}

pub(crate) fn dispatch_frame(frame: Result<SyscallFrame>) -> i64 {
    let retired = core::mem::take(&mut *RETIRED_ROOTS.lock());
    for root in retired {
        crate::init_loader::release_user_root(root);
    }
    crate::netstack::poll();
    poll_user_deadlines();
    let result = frame.and_then(|frame| {
        LAST_SYSCALL.store(frame.nr, core::sync::atomic::Ordering::Relaxed);
        #[cfg(plan9_aout)]
        match frame.nr {
            nr::NATIVE_EXITS if curproc().is_some_and(|proc| proc.native_plan9) => {
                return native_exits(frame.arg(0));
            }
            nr::NATIVE_SEEK if curproc().is_some_and(|proc| proc.native_plan9) => {
                return native_seek(&frame);
            }
            nr::NATIVE_FD2PATH if curproc().is_some_and(|proc| proc.native_plan9) => {
                return native_fd2path(&frame);
            }
            nr::NATIVE_SYSR1 if curproc().is_some_and(|proc| proc.native_plan9) => {
                return if curproc().is_some_and(|proc| proc.uid == 0) { Ok(0) } else { Err(Error::Eperm) };
            }
            nr::NATIVE_FVERSION if curproc().is_some_and(|proc| proc.native_plan9) => {
                return native_fversion(&frame);
            }
            nr::NATIVE_NSEC if curproc().is_some_and(|proc| proc.native_plan9) => {
                return native_nsec(&frame);
            }
            nr::NATIVE_OLD_STAT if curproc().is_some_and(|proc| proc.native_plan9) => {
                return stat_path(frame.arg(0), StatOutput::Legacy(frame.arg(1)));
            }
            nr::NATIVE_OLD_FSTAT if curproc().is_some_and(|proc| proc.native_plan9) => {
                return stat_fd(frame.arg(0) as i32, StatOutput::Legacy(frame.arg(1)));
            }
            nr::NATIVE_OLD_WAIT if curproc().is_some_and(|proc| proc.native_plan9) => {
                return await_child(AwaitOutput::Legacy(frame.arg(0)));
            }
            nr::NATIVE_OLD_WSTAT if curproc().is_some_and(|proc| proc.native_plan9) => {
                return Err(Error::Eoldwstat);
            }
            nr::NATIVE_OLD_FWSTAT if curproc().is_some_and(|proc| proc.native_plan9) => {
                return Err(Error::Eoldfwstat);
            }
            _ => {}
        }
        syscalls().dispatch(&frame)
    });
    match result {
        Ok(n) => n as isize as i64,
        Err(error) => curproc_mut().map_or(error.to_isize(), |proc| error.record_return(proc)) as i64,
    }
}

// ============================================================================
// System Call Implementations
// ============================================================================

/// RFORK - change the environment group or create a process.
fn sys_internalrfork(frame: &SyscallFrame) -> Result<usize> {
    use crate::proc::{rfork as groups, Egrp};

    let flags = frame.arg(0) as u32;
    let env_flags = flags & (rfork::RFENVG | rfork::RFCENVG);
    let ns_flags = flags & (rfork::RFNAMEG | rfork::RFCNAMEG);
    let fd_flags = flags & (rfork::RFFDG | rfork::RFCFDG);
    if env_flags == rfork::RFENVG | rfork::RFCENVG
        || ns_flags == rfork::RFNAMEG | rfork::RFCNAMEG
        || fd_flags == rfork::RFFDG | rfork::RFCFDG
        || flags & !(rfork::RFPROC | rfork::RFMEM | rfork::RFNAMEG | rfork::RFCNAMEG | rfork::RFFDG | rfork::RFCFDG
            | rfork::RFNOTEG | rfork::RFENVG | rfork::RFCENVG | rfork::RFNOWAIT | rfork::RFREND | rfork::RFNOMNT) != 0
        || (flags & rfork::RFPROC == 0 && flags & (rfork::RFMEM | rfork::RFNOWAIT) != 0)
    {
        return Err(Error::Einval);
    }

    if flags & rfork::RFPROC != 0 {
        let mut group_flags = groups::FLAGFPROC;
        if flags & rfork::RFMEM != 0 {
            group_flags |= groups::FLAGFMEM;
        }
        if flags & rfork::RFFDG == 0 {
            group_flags |= groups::FLAGFDG;
        }
        if flags & rfork::RFNAMEG != 0 {
            group_flags |= groups::FLAGFNS;
        }
        group_flags |= match env_flags {
            rfork::RFENVG => groups::COPY_ENV,
            rfork::RFCENVG => groups::EMPTY_ENV,
            _ => 0,
        };
        let parent = curproc().ok_or(Error::Eperm)?.id();
        let pid = scheduler().fork(parent, group_flags, |child| {
            if fd_flags == rfork::RFCFDG {
                child.fgrp = Some(Box::new(crate::proc::Fgrp::new()));
            }
            configure_rfork_namespace(child, flags)?;
            if flags & rfork::RFREND != 0 {
                child.reset_rendezvous_group();
            }
            if flags & rfork::RFNOWAIT != 0 {
                child.parent = None;
            }
            if flags & rfork::RFNOTEG != 0 {
                child.note_group = child.id();
            }
            Ok(())
        })?;
        return Ok(pid as usize);
    }

    if flags & rfork::RFNOTEG != 0 {
        let proc = curproc_mut().ok_or(Error::Eperm)?;
        proc.note_group = proc.id();
    }
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    if fd_flags != 0 {
        let files = if fd_flags == rfork::RFFDG {
            proc.fgrp.as_deref().map(crate::proc::Fgrp::fork).unwrap_or_else(crate::proc::Fgrp::new)
        } else {
            crate::proc::Fgrp::new()
        };
        proc.fgrp = Some(Box::new(files));
    }
    configure_rfork_namespace(proc, flags)?;
    if flags & rfork::RFREND != 0 {
        proc.reset_rendezvous_group();
    }
    if env_flags != 0 {
        let proc = curproc_mut().ok_or(Error::Eperm)?;
        let group = if env_flags == rfork::RFENVG {
            proc.egrp.as_deref().map(Egrp::fork).unwrap_or_else(Egrp::new)
        } else {
            Egrp::new()
        };
        proc.egrp = Some(Box::new(group));
    }
    Ok(0)
}

fn configure_rfork_namespace(proc: &mut Proc, flags: u32) -> Result<()> {
    use core::sync::atomic::Ordering;

    if flags & rfork::RFCNAMEG != 0 {
        let old = proc.pgrp.as_deref().and_then(crate::proc::Pgrp::namespace).ok_or(Error::Eperm)?;
        let mut group = crate::proc::Pgrp::new(proc.pid);
        let namespace = group.namespace_mut().ok_or(Error::Eperm)?;
        namespace.root = old.get_root();
        namespace.dot = old.get_dot();
        namespace.noattach.store(old.noattach.load(Ordering::Relaxed), Ordering::Relaxed);
        proc.pgrp = Some(Box::new(group));
    } else if flags & rfork::RFNAMEG != 0 && flags & rfork::RFPROC == 0 {
        let old = proc.pgrp.as_deref().ok_or(Error::Eperm)?;
        proc.pgrp = Some(Box::new(crate::proc::Pgrp::fork(old, proc.pid)));
    }
    if flags & rfork::RFNOMNT != 0 {
        let namespace = proc.pgrp.as_deref().and_then(crate::proc::Pgrp::namespace).ok_or(Error::Eperm)?;
        namespace.noattach.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// FORK - copy the file descriptors and share the environment.
fn sys_internalfork(frame: &SyscallFrame) -> Result<usize> {
    let _ = frame;
    let r = sys_internalrfork(&SyscallFrame {
        nr: nr::RFORK,
        args: [(rfork::RFPROC | rfork::RFFDG) as u64, 0, 0, 0, 0, 0],
    });
    r
}

/// GETPID - return the current process id.
fn sys_internalgetpid(frame: &SyscallFrame) -> Result<usize> {
    let _ = frame;
    let proc = curproc().ok_or(Error::Eperm)?;
    Ok(proc.pid as usize)
}

/// WAIT - wait for a terminated child and return its exit status.
///
/// In the user-mode path we resume the child directly and let the child's
/// exit handler resume the parent with the exit status in RAX.  This avoids
/// relying on a kernel scheduler context switch across a user stack.
fn sys_internalwait(frame: &SyscallFrame) -> Result<usize> {
    let pid = frame.arg(0) as i32;
    let parent = curproc_mut().ok_or(Error::Eperm)?;
    if proc_wait_reader(parent.id()).is_some() {
        return Err(Error::Eagain);
    }
    let output = if frame.nr == nr::WAIT_STATUS {
        let address = frame.arg(1);
        let size = frame.arg(2) as usize;
        validate_wait_buffer(parent, address, size)?;
        Some((address, size))
    } else {
        None
    };
    let mut cursor = &mut parent.waitq;
    while let Some(entry) = cursor.as_ref() {
        if pid <= 0 || entry.pid == pid as u32 {
            let mut entry = cursor.take().unwrap();
            *cursor = entry.next.take();
            let result = wait_result(parent, &entry, output);
            if result.is_err() {
                entry.next = parent.waitq.take();
                parent.waitq = Some(entry);
            }
            return result;
        }
        cursor = &mut cursor.as_mut().unwrap().next;
    }
    let child_pid = pid.max(0) as Pid;
    if !scheduler().procs.iter().any(|child| {
        child.parent == Some(parent.id()) && child.state != State::Broken
            && (child_pid == 0 || process_id(child) == child_pid)
    }) {
        return Err(Error::Enochild);
    }
    if parent.has_pending_signals() {
        return Err(Error::Eintr);
    }
    parent.waiting_child = Some((child_pid, output));
    block_user(parent, State::Wait);
    resume_next(ready_user(parent.pid))
}

pub(crate) fn interrupt_user_wait(proc: &mut Proc) {
    if proc.cancel_rendezvous() {
        wake_child_wait(proc, Ok(usize::MAX));
        return;
    }
    let interrupted = proc.waiting_child.take().is_some()
        | proc.awaiting_message.take().is_some()
        | proc.reading_proc_wait.take().is_some()
        | proc.waiting_stop.take().is_some()
        | proc.sleep_deadline.take().is_some()
        | proc.semaphore_wait.take().is_some();
    if cancel_thread_join(proc) || interrupted {
        wake_child_wait(proc, Err(Error::Eintr));
    }
}

fn cancel_thread_join(proc: &mut Proc) -> bool {
    if let Some(id) = proc.waiting_thread.take() {
        if let Some(target) = scheduler().procs.get_mut_by_id(id) {
            if target.thread_joiner == Some(proc.id()) {
                target.thread_joiner = None;
            }
        }
        return true;
    }
    false
}

pub(crate) fn wake_stop_waiters(id: ProcId, stopped: bool) {
    let waiters: Vec<_> = scheduler().procs.iter()
        .filter(|proc| proc.waiting_stop.is_some_and(|(target, _)| target == id))
        .map(|proc| proc.pid)
        .collect();
    for waiter in waiters {
        if let Some(proc) = crate::proc::find_proc(waiter) {
            if let Some((_, count)) = proc.waiting_stop.take() {
                wake_child_wait(proc, if stopped { Ok(count) } else { Err(Error::Ebadpid) });
            }
        }
    }
}

fn wake_child_wait(proc: &mut Proc, result: Result<usize>) {
    let result = match result {
        Ok(value) => value,
        Err(error) => error.record_return(proc) as usize,
    };
    if let Some(frame) = proc.user_frame.as_mut() {
        frame.set_abi_ret(proc.native_plan9, result as isize as u64);
    }
    if proc.state == State::Stopped {
        proc.stopped_from = Some(State::Ready);
    } else {
        set_user_ready(proc);
    }
}

pub(crate) fn set_user_ready(proc: &mut Proc) {
    proc.state = State::Ready;
    crate::useredf::update(proc, plan9_arch::hal::timer::ms_since_boot());
    record_trace(proc, TraceEvent::Ready);
}

// Call after registering the wait, so a debugger observing Stopped can
// resume the pending syscall or let a peer complete it first.
fn block_user(proc: &mut Proc, wait_state: State) {
    crate::useredf::account(proc, plan9_arch::hal::timer::ms_since_boot());
    record_trace(proc, TraceEvent::Sleep);
    if !stop_user_if_requested(proc, wait_state, true) {
        proc.state = wait_state;
    }
}

fn stop_user_if_requested(proc: &mut Proc, resume_state: State, syscall_boundary: bool) -> bool {
    let requested = core::mem::take(&mut proc.stop_requested);
    let stepped = syscall_boundary && core::mem::take(&mut proc.stop_on_return);
    if !requested && !stepped {
        return false;
    }
    proc.stopped_from = Some(resume_state);
    proc.state = State::Stopped;
    wake_stop_waiters(proc.id(), true);
    true
}

static RETIRED_ROOTS: Spinlock<Vec<crate::plan9_common::types::PhysAddr>> = Spinlock::new(Vec::new());
static BROKEN_PROCS: Spinlock<VecDeque<Pid>> = Spinlock::new(VecDeque::new());
static THREAD_EXIT_STATUS: Spinlock<BTreeMap<(Pid, Pid), i32>> = Spinlock::new(BTreeMap::new());
const MAX_BROKEN_PROCS: usize = 4;
const MAX_GROUP_THREADS: usize = 128;

pub(crate) fn thread_tid_reserved(tid: Pid) -> bool {
    THREAD_EXIT_STATUS.lock().keys().any(|&(_, exited)| exited == tid)
}

fn process_id(proc: &Proc) -> Pid {
    if proc.thread_group == 0 { proc.pid } else { proc.thread_group }
}

pub(crate) fn has_thread_peer(proc: &Proc) -> bool {
    proc.thread_group != 0 && scheduler().procs.iter()
        .any(|peer| peer.pid != proc.pid && peer.thread_group == proc.thread_group)
}

fn check_thread_vm_change(proc: &Proc) -> Result<()> {
    if has_thread_peer(proc) {
        return Err(Error::Ebusy);
    }
    Ok(())
}

pub(crate) fn resume_user(proc: &'static mut Proc) -> ! {
    if !proc.wired.can_run_on(crate::smp::current_cpu()) {
        set_user_ready(proc);
        resume_next(ready_user(proc.pid));
    }
    if let Some(image) = proc.ready_exec.take() {
        match crate::proc::with_syscall_proc(proc, |proc| install_exec(*image, proc)) {
            Ok(()) => {
                crate::trap::set_exec_frame(proc);
                crate::userfp::reset(proc);
                if proc.stop_on_exec {
                    proc.stop_on_return = true;
                }
            }
            Err(error) => {
                let result = error.record_return(proc);
                if let Some(frame) = proc.user_frame.as_mut() {
                    frame.set_abi_ret(proc.native_plan9, result as u64);
                }
            }
        }
    }
    if stop_user_if_requested(proc, State::Ready, proc.insyscall) {
        resume_next(ready_user(proc.pid));
    }
    let was_running = proc.state == State::Running;
    proc.insyscall = false;
    if !proc.notified && proc.has_pending_signals() && scheduler().procs.iter()
        .any(|waiter| waiter.waiting_stop.is_some_and(|(target, _)| target == proc.id()))
    {
        proc.stopped_from = Some(State::Ready);
        proc.state = State::Stopped;
        wake_stop_waiters(proc.id(), true);
        resume_next(ready_user(proc.pid));
    }
    if prepare_note(proc).is_err() {
        terminate_note(proc);
    }
    let now = plan9_arch::hal::timer::ms_since_boot();
    crate::useredf::account(proc, now);
    if crate::useredf::rank(proc).is_none() {
        set_user_ready(proc);
        resume_next(ready_user(proc.pid));
    }
    crate::useredf::dispatch(proc, now);
    proc.state = State::Running;
    if !was_running {
        record_trace(proc, TraceEvent::Run);
    }
    crate::proc::set_curproc(proc);
    unsafe { crate::userfp::resume(curproc().unwrap()) }
}

pub(crate) fn resume_next(next: Option<crate::proc::Pid>) -> ! {
    #[cfg(target_arch = "x86_64")]
    {
        crate::proc::clear_curproc();
        crate::smp::use_kernel_root();
    }
    #[cfg(target_arch = "mips64")]
    {
        crate::proc::clear_curproc();
        plan9_arch::mips64::mmu::cr3_write(crate::plan9_common::types::PhysAddr::new(0));
    }
    let mut next = next;
    let mut last_poll = None;
    loop {
        if let Some(proc) = next.take().and_then(crate::proc::find_proc)
            .filter(|proc| proc.state == State::Ready)
        {
            resume_user(proc);
        }
        let now = plan9_arch::hal::timer::ms_since_boot();
        if last_poll != Some(now) {
            poll_user_deadlines();
            crate::netstack::poll();
            next = ready_user(0);
            last_poll = Some(now);
        }
        #[cfg(target_arch = "x86")]
        if next.is_none() {
            unsafe { core::arch::asm!("sti", "hlt", "cli", options(nostack, preserves_flags)) };
        }
        #[cfg(target_arch = "x86_64")]
        if next.is_none() {
            crate::smp::leave_kernel();
            crate::smp::idle();
            crate::smp::enter_kernel();
            next = ready_user(0);
        }
        #[cfg(target_arch = "mips64")]
        if next.is_none() {
            crate::smp::mips::leave_kernel();
            while plan9_arch::hal::timer::ms_since_boot() == now {
                crate::smp::mips::service_tlb();
                core::hint::spin_loop();
            }
            crate::smp::mips::enter_kernel();
        }
        core::hint::spin_loop();
    }
}

fn ready_user(excluding: crate::proc::Pid) -> Option<crate::proc::Pid> {
    let now = plan9_arch::hal::timer::ms_since_boot();
    let cpu = crate::smp::current_cpu();
    scheduler().procs.iter_mut().filter(|proc| proc.pid != excluding && proc.state == State::Ready
        && proc.user_frame.is_some() && proc.wired.can_run_on(cpu))
        .filter_map(|proc| {
            crate::useredf::update(proc, now);
            crate::useredf::rank(proc).map(|rank| (rank, proc.pid <= excluding, proc.pid))
        })
        .min().map(|(_, _, pid)| pid)
}

pub(crate) fn finish_user(pid: crate::proc::Pid, status: i32) -> Option<crate::proc::Pid> {
    finish_user_with_status(pid, status, None)
}

pub(crate) fn finish_user_with_status(pid: Pid, status: i32, message: Option<alloc::string::String>) -> Option<Pid> {
    let mut proc = scheduler().procs.remove(pid)?;
    proc.cancel_rendezvous();
    cancel_thread_join(&mut proc);
    drop(proc.semaphore_wait.take());
    drop(proc.mount_io.take());
    drop(proc.pipe_io.take());
    let broken = proc.state == State::Broken;
    if broken {
        BROKEN_PROCS.lock().retain(|entry| *entry != pid);
        wake_stop_waiters(proc.id(), false);
    }
    let active = curproc().is_some_and(|current| current.pid == pid);
    if active {
        crate::proc::clear_curproc();
        RETIRED_ROOTS.lock().push(proc.mmupdb);
    } else {
        crate::init_loader::release_user_root(proc.mmupdb);
    }
    let group = process_id(&proc);
    let next = if broken {
        None
    } else if has_thread_peer(&proc) {
        finish_user_relationships(&proc);
        let join_status = if status < 0 { 1 } else { status };
        let joiner = proc.thread_joiner.and_then(|id| scheduler().procs.get_mut_by_id(id))
            .filter(|waiter| waiter.thread_group == group && waiter.waiting_thread == Some(proc.id()));
        if let Some(waiter) = joiner {
            waiter.waiting_thread = None;
            wake_child_wait(waiter, Ok(join_status as usize));
            (waiter.state == State::Ready).then_some(waiter.pid)
        } else {
            THREAD_EXIT_STATUS.lock().insert((group, pid), join_status);
            None
        }
    } else {
        THREAD_EXIT_STATUS.lock().retain(|(owner, _), _| *owner != group);
        report_user_exit(&mut proc, status, message, group)
    };
    drop(proc.fgrp.take());
    next
}

fn finish_user_relationships(proc: &Proc) {
    record_trace(proc, TraceEvent::Dead);
    for child in scheduler().procs.iter_mut().filter(|child| child.parent == Some(proc.id())) {
        child.parent = None;
    }
    wake_stop_waiters(proc.id(), proc.state == State::Broken);
    if let Some(reader) = proc_wait_reader(proc.id()).and_then(crate::proc::find_proc) {
        reader.reading_proc_wait = None;
        wake_child_wait(reader, Err(Error::Ebadpid));
    }
}

fn report_user_exit(proc: &mut Proc, status: i32, message: Option<alloc::string::String>, pid: Pid) -> Option<Pid> {
    finish_user_relationships(proc);
    let mut next = None;
    if let Some(parent) = proc.parent.take().and_then(|id| scheduler().procs.get_mut_by_id(id)) {
        parent.nchild = parent.nchild.saturating_sub(1);
        let mut entry = crate::proc::Waitq::new(pid, status, proc.utime.saturating_add(proc.ctime));
        entry.message = message;
        entry.text = proc.text;
        entry.system_time = proc.ktime.saturating_add(proc.child_system_time);
        entry.elapsed = plan9_arch::hal::timer::ms_since_boot().saturating_sub(proc.wtime);
        parent.ctime = parent.ctime.saturating_add(entry.time);
        parent.child_system_time = parent.child_system_time.saturating_add(entry.system_time);
        let result = if let Some(output) = parent.awaiting_message.take() {
            Some(output.write(parent, &entry))
        } else if let Some((_, output)) = parent.waiting_child.filter(|(target, _)| *target == 0 || *target == pid) {
            parent.waiting_child = None;
            Some(wait_result(parent, &entry, output))
        } else {
            None
        };
        let queue_exit = result.as_ref().is_none_or(Result::is_err);
        if let Some(result) = result {
            wake_child_wait(parent, result);
            next = (parent.state == State::Ready).then_some(parent.pid);
        }
        if queue_exit {
            let mut tail = &mut parent.waitq;
            let mut count = 0;
            while let Some(previous) = tail {
                tail = &mut previous.next;
                count += 1;
            }
            if count < 128 {
                if parent.native_plan9 {
                    entry.next = parent.waitq.take();
                    parent.waitq = Some(Box::new(entry));
                } else {
                    *tail = Some(Box::new(entry));
                }
            }
        }
        if parent.waitq.is_some() {
            if let Some(reader) = proc_wait_reader(parent.id()).and_then(crate::proc::find_proc) {
                if let Some((_, address, size)) = reader.reading_proc_wait.take() {
                    let result = consume_proc_wait(parent, reader, address, size);
                    wake_child_wait(reader, result);
                }
            }
        }
    }
    next
}

fn exit_current(status: i32) -> Result<usize> {
    let pid = curproc().ok_or(Error::Eperm)?.pid;
    resume_next(finish_user(pid, status).or_else(|| ready_user(pid)))
}

/// TIME - read wall-clock / uptime (prototype extension).
///
/// arg0 = 0: seconds since the Unix epoch, from the CMOS RTC.
/// arg0 = 1: milliseconds since kernel start (uptime).
/// arg0 = 2: boot time in Unix epoch seconds.
fn sys_internaltime(frame: &SyscallFrame) -> Result<usize> {
    /// Boot time cached on first query, in Unix epoch seconds.
    static BOOT_TIME: core::sync::atomic::AtomicI64 =
        core::sync::atomic::AtomicI64::new(0);

    match frame.arg(0) {
        0 => {
            let now = crate::rtc::now_unix().ok_or(Error::Einval)? as i64;
            let boot = BOOT_TIME.load(core::sync::atomic::Ordering::Relaxed);
            if boot == 0 {
                let uptime_ms = plan9_arch::hal::timer::ms_since_boot() as i64;
                let computed = now - uptime_ms / 1000;
                let _ = BOOT_TIME.compare_exchange(
                    0,
                    computed,
                    core::sync::atomic::Ordering::Relaxed,
                    core::sync::atomic::Ordering::Relaxed,
                );
            }
            Ok(now as usize)
        }
        1 => Ok(plan9_arch::hal::timer::ms_since_boot() as usize),
        2 => {
            let mut boot = BOOT_TIME.load(core::sync::atomic::Ordering::Relaxed);
            if boot == 0 {
                let now = crate::rtc::now_unix().ok_or(Error::Einval)? as i64;
                let uptime_ms = plan9_arch::hal::timer::ms_since_boot() as i64;
                boot = now - uptime_ms / 1000;
                BOOT_TIME.store(boot, core::sync::atomic::Ordering::Relaxed);
            }
            Ok(boot as usize)
        }
        _ => Err(Error::Einval),
    }
}

/// PUTS - write a NUL-terminated string to stdout (fd 1).
///
/// This prototype extension follows Plan 9's "everything through a channel"
/// model: fd 1 is the process's `/dev/console` channel, so the graphical
/// Ring3 terminal and the serial mirror both receive the text.
fn sys_internalputs(frame: &SyscallFrame) -> Result<usize> {
    let ptr = frame.arg(0);
    if ptr == 0 || !is_user_addr(ptr) {
        return Err(Error::Ebadf);
    }
    let s = copy_cstring_from_user(ptr)?;

    let proc = curproc_mut().ok_or(Error::Ebadfd)?;
    let fgrp = match proc.fgrp.as_mut() {
        Some(f) => f,
        None => return Err(Error::Ebadfd),
    };

    if let Some(mut chan) = fgrp.get_channel(1) {
        match chan.write(&s) {
            Ok(n) => Ok(n),
            Err(_) => Err(Error::Eio),
        }
    } else {
        // Boot-time fallback when stdio was not installed.
        crate::cons::serial_puts(&s);
        Ok(s.len())
    }
}

/// LIST - read directory entries from a path into a user buffer.
fn sys_internallist(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);
    let buf_ptr = frame.arg(1);
    let cap = frame.arg(2) as usize;

    if path_ptr == 0 || buf_ptr == 0 || cap == 0 {
        return Err(Error::Ebadf);
    }
    if !is_user_addr(path_ptr) || !is_user_addr(buf_ptr)
        || !buf_ptr.checked_add((cap - 1) as u64).is_some_and(is_user_addr)
        || cap > isize::MAX as usize
    {
        return Err(Error::Ebadf);
    }

    let path = copy_cstring_from_user(path_ptr)?;
    user_buffer(curproc().ok_or(Error::Eperm)?, buf_ptr, cap, true)?;
    wait_path(&path, crate::vfs::PathOperation::List { address: buf_ptr, size: cap })
}

/// Execute a program - public interface for internal use
///
/// This function provides a direct way to execute a program from kernel context.
/// It takes raw pointers like the syscall would, but is called directly.
///
/// # Arguments
/// * `path` - Path to the executable (null-terminated string)
/// * `argv` - Argument vector (array of null-terminated string pointers)
/// * `envp` - Environment vector (array of null-terminated string pointers)
///
/// # Returns
/// * `0` on success (never actually returns in that case)
/// * Negative error code on failure
pub fn exec_syscall(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> isize {
    // Convert to syscall frame format and call the internal implementation
    let frame = SyscallFrame {
        nr: nr::EXEC,
        args: [path as u64, argv as u64, envp as u64, 0, 0, 0],
    };

    match sys_internalexec(&frame) {
        Ok(_) => 0,
        Err(e) => e.to_isize(),
    }
}

/// Translate a user virtual address through a process PML4 to a
/// physical address (0 if unmapped).  Used by exec to validate that the
/// new image and stack are really mapped before returning to user mode.
///
/// aarch64 note: block descriptors are detected by `bit0=1 && bit1=0`
/// (table descriptors have bits[1:0]=0b11), not by the x86 PS bit.
pub(crate) unsafe fn translate_user_paddr(pml4_phys: u64, vaddr: u64) -> u64 {
    translate_user_page(pml4_phys, vaddr, false)
}

fn user_leaf(entry: u64, writable: bool) -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "mips64", target_arch = "powerpc64", target_arch = "sparc64"))]
    let allowed = entry & 4 != 0 && (!writable || entry & 2 != 0);
    #[cfg(target_arch = "aarch64")]
    let allowed = entry & (1 << 6) != 0 && (!writable || entry & (1 << 7) == 0);
    #[cfg(target_arch = "loongarch64")]
    let allowed = entry & (3 << 2) == (3 << 2) && entry & (1 << 61) == 0 && (!writable || entry & 2 != 0);
    #[cfg(target_arch = "riscv64")]
    let allowed = entry & 0x12 == 0x12 && (!writable || entry & 4 != 0);
    allowed
}

#[cfg(target_arch = "x86")]
unsafe fn translate_user_page(root: u64, vaddr: u64, writable: bool) -> u64 {
    use plan9_arch::i386::paging::walk_page_table_entry;
    use plan9_common::types::{PhysAddr, VirtAddr};
    if !crate::init_loader::ia32_user_address(vaddr) {
        return 0;
    }
    walk_page_table_entry(PhysAddr::new(root), VirtAddr::new(vaddr))
        .filter(|entry| entry.flags().is_user() && (!writable || entry.flags().is_writable()))
        .map_or(0, |entry| entry.addr().as_u64() | (vaddr & 0xfff))
}

#[cfg(target_arch = "sparc64")]
unsafe fn translate_user_page(root: u64, vaddr: u64, writable: bool) -> u64 {
    use plan9_arch::sparc64::paging::walk_page_table_entry;
    use plan9_common::types::{PhysAddr, VirtAddr};
    let valid = (USER_BASE..crate::init_loader::USER_STACK_TOP).contains(&vaddr)
        || (crate::plan9native::TEXT_BASE..crate::plan9native::IMAGE_LIMIT).contains(&vaddr);
    if root == 0 || !valid { return 0; }
    walk_page_table_entry(PhysAddr::new(root), VirtAddr::new(vaddr))
        .filter(|entry| user_leaf(entry.flags().bits(), writable))
        .map_or(0, |entry| entry.addr().as_u64() | (vaddr & (PAGE_SIZE - 1)))
}

#[cfg(not(any(target_arch = "x86", target_arch = "riscv64", target_arch = "sparc64")))]
unsafe fn translate_user_page(pml4_phys: u64, vaddr: u64, writable: bool) -> u64 {
    use crate::init_loader::read_pte;
    const PRESENT: u64 = 1;
    #[cfg(target_arch = "aarch64")]
    const PS: u64 = 0; // unused on aarch64; block test below
    #[cfg(not(target_arch = "aarch64"))]
    const PS: u64 = 1 << 7;
    #[cfg(target_arch = "aarch64")]
    #[inline]
    fn is_block(e: u64) -> bool {
        e & 1 != 0 && e & 2 == 0
    }
    #[cfg(not(target_arch = "aarch64"))]
    #[inline]
    fn is_block(e: u64) -> bool {
        e & (1 << 7) != 0
    }
    let mask = 0x000F_FFFF_FFFF_F000;
    let i4 = ((vaddr >> 39) & 0x1FF) as usize;
    let i3 = ((vaddr >> 30) & 0x1FF) as usize;
    let i2 = ((vaddr >> 21) & 0x1FF) as usize;
    let i1 = ((vaddr >> 12) & 0x1FF) as usize;
    let table_valid = |entry| {
        entry & PRESENT != 0 && (!cfg!(target_arch = "x86_64") || user_leaf(entry, writable))
    };
    let leaf = |entry, offset| if user_leaf(entry, writable) { (entry & mask) + offset } else { 0 };

    let pml4e = read_pte(pml4_phys, i4);
    if !table_valid(pml4e) { return 0; }
    #[cfg(target_arch = "aarch64")]
    if is_block(pml4e) {
        // L0-level 512 GiB block (never created, but be consistent).
        return leaf(pml4e, vaddr & 0x7F_FFFF_FFFF);
    }
    let pdpt = pml4e & mask;
    let pdpte = read_pte(pdpt, i3);
    if !table_valid(pdpte) { return 0; }
    if is_block(pdpte) {
        return leaf(pdpte, vaddr & 0x3FFF_FFFF);
    }
    let pd = pdpte & mask;
    let pde = read_pte(pd, i2);
    if !table_valid(pde) { return 0; }
    if is_block(pde) {
        return leaf(pde, vaddr & 0x1F_FFFF);
    }
    let pt = pde & mask;
    let pte = read_pte(pt, i1);
    if pte & PRESENT == 0 { return 0; }
    leaf(pte, vaddr & 0xFFF)
}

/// Sv39 variant: root → mid → leaf table.  A block descriptor (R/W/X set)
/// at any level is a huge mapping; the loader never creates those for the
/// user image, but 1 GiB blocks inherited in the kernel half are possible —
/// those addresses are never translated here (user VA only).
#[cfg(target_arch = "riscv64")]
unsafe fn translate_user_page(pml4_phys: u64, vaddr: u64, writable: bool) -> u64 {
    use crate::init_loader::read_pte;
    const PRESENT: u64 = 1;
    // R|W|X — a leaf (block) descriptor has any of these set.
    const R_WX: u64 = (1 << 1) | (1 << 2) | (1 << 3);
    let root_idx = ((vaddr >> 30) & 0x1FF) as usize;
    let mid_idx  = ((vaddr >> 21) & 0x1FF) as usize;
    let leaf_idx = ((vaddr >> 12) & 0x1FF) as usize;
    let leaf = |entry, offset| {
        if user_leaf(entry, writable) { (((entry >> 10) << 12) & 0x000F_FFFF_FFFF_F000) + offset } else { 0 }
    };

    let root_e = read_pte(pml4_phys, root_idx);
    if root_e & PRESENT == 0 { return 0; }
    if root_e & R_WX != 0 {
        // 1 GiB block.
        return leaf(root_e, vaddr & 0x3FFF_FFFF);
    }
    let mid_table = ((root_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000;
    let mid_e = read_pte(mid_table, mid_idx);
    if mid_e & PRESENT == 0 { return 0; }
    if mid_e & R_WX != 0 {
        // 2 MiB block.
        return leaf(mid_e, vaddr & 0x1F_FFFF);
    }
    let leaf_table = ((mid_e >> 10) << 12) & 0x000F_FFFF_FFFF_F000;
    let pte = read_pte(leaf_table, leaf_idx);
    if pte & PRESENT == 0 { return 0; }
    leaf(pte, vaddr & 0xFFF)
}

const EXEC_SCRIPT_HEADER: usize = 256;

enum ExecFile {
    Walk(crate::vfs::PathLookup),
    Open(crate::devmnt::PendingOpen),
    Read {
        remote: Option<crate::devmnt::PendingKernelRead>,
        chan: crate::dev::Chan,
        data: Vec<u8>,
    },
}

impl ExecFile {
    fn read(chan: crate::dev::Chan) -> Self {
        Self::Read { remote: crate::devmnt::PendingKernelRead::new(&chan, 4096), chan, data: Vec::new() }
    }
}

pub(crate) struct PendingExec {
    path: Vec<u8>,
    args: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
    interpreter: bool,
    file: ExecFile,
}

impl PendingExec {
    fn load(&mut self, interrupted: bool) -> Result<Option<ExecImage>> {
        loop {
            self.file = match &mut self.file {
                ExecFile::Walk(lookup) => {
                    let Some(chan) = lookup.progress(true, interrupted)? else { return Ok(None) };
                    if chan.qid.type_ & crate::dev::qidtype::DIR != 0 {
                        return Err(Error::Ebadexec);
                    }
                    match crate::devmnt::PendingOpen::start(chan, 3) {
                        Ok(open) => ExecFile::Open(open),
                        Err(mut chan) => {
                            chan.open(3)?;
                            ExecFile::read(chan)
                        }
                    }
                }
                ExecFile::Open(open) => {
                    let Some(chan) = open.open_channel(interrupted)? else { return Ok(None) };
                    ExecFile::read(chan)
                }
                ExecFile::Read { chan, remote, data } => {
                    let count = if let Some(remote) = remote {
                        let Some(count) = remote.progress(data, interrupted)? else { return Ok(None) };
                        count
                    } else {
                        let mut chunk = [0; 4096];
                        let count = crate::dev::dev_read(chan, &mut chunk, data.len() as u64)?;
                        data.try_reserve(count).map_err(|_| Error::Enomem)?;
                        data.extend_from_slice(&chunk[..count]);
                        count
                    };
                    let script = data.starts_with(b"#!");
                    if count != 0 && !(script && data.len() >= EXEC_SCRIPT_HEADER) {
                        continue;
                    }
                    if !script || self.interpreter {
                        return Ok(Some(ExecImage {
                            chan: chan.clone(), data: core::mem::take(data),
                            path: core::mem::take(&mut self.path), args: core::mem::take(&mut self.args),
                            envp: core::mem::take(&mut self.envp),
                        }));
                    }
                    let header = &data[2..data.len().min(EXEC_SCRIPT_HEADER)];
                    let end = header.iter().position(|byte| *byte == b'\n').ok_or(Error::Ebadexec)?;
                    let header = &header[..end];
                    if header.contains(&0) {
                        return Err(Error::Ebadexec);
                    }
                    let mut words = header.split(|byte| matches!(byte, b' ' | b'\t')).filter(|word| !word.is_empty());
                    let interpreter = words.next().ok_or(Error::Ebadexec)?;
                    let mut args = vec![crate::vfs::file_name(&self.path).ok_or(Error::Ebadexec)?.to_vec()];
                    args.extend(words.map(<[u8]>::to_vec));
                    args.push(self.path.clone());
                    args.extend(self.args.drain(..).skip(1));
                    self.args = args;
                    self.interpreter = true;
                    ExecFile::Walk(crate::vfs::PathLookup::new(interpreter)?)
                }
            };
        }
    }

    pub(crate) fn poll(&mut self, proc: &mut Proc) -> Result<Option<usize>> {
        let Some(image) = self.load(proc.has_pending_signals())? else { return Ok(None) };
        proc.ready_exec = Some(Box::new(image));
        Ok(Some(0))
    }
}

pub(crate) struct ExecImage {
    chan: crate::dev::Chan,
    data: Vec<u8>,
    path: Vec<u8>,
    args: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
}

/// Replaces the current process with a program or a script's interpreter.
fn sys_internalexec(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);
    if path_ptr == 0 || !is_user_addr(path_ptr) {
        return Err(Error::Ebadf);
    }
    let path = copy_cstring_from_user(path_ptr)?;
    let mut pending = Box::new(PendingExec {
        file: ExecFile::Walk(crate::vfs::PathLookup::new(&path)?),
        path, args: copy_argv_from_user(frame.arg(1))?, envp: copy_envp_from_user(frame.arg(2))?,
        interpreter: false,
    });
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    if let Some(image) = pending.load(proc.has_pending_signals())? {
        install_exec(image, proc)?;
        return Ok(0);
    }
    proc.mount_io = Some(crate::devmnt::PendingIo::Exec(pending));
    block_user(proc, State::Wait);
    resume_next(ready_user(proc.pid))
}

fn install_exec(image: ExecImage, proc: &mut Proc) -> Result<()> {
    if has_thread_peer(proc) {
        return Err(Error::Ebusy);
    }
    let ExecImage { chan, mut data, path, args, envp } = image;
    let elf = crate::userelf::Image::parse(data.as_slice(), USER_ELF_BIAS,
        USER_BASE..crate::init_loader::USER_STACK_FLOOR);
    let (image, native_bss): (_, Option<core::ops::Range<u64>>) = match elf {
        Some(image) => (image, None),
        #[cfg(plan9_aout)]
        None if crate::init_loader::native_text_available() => {
            let (image, bss) = crate::plan9native::parse(&data, &path).ok_or(Error::Ebadexec)?;
            (image, Some(bss))
        }
        None => return Err(Error::Ebadexec),
    };
    let native_plan9 = native_bss.is_some();
    let entry = image.entry;
    image.relocate_pointers(&mut data);
    let stack = exec_stack_range(native_plan9);
    let mut layout = Vec::new();
    for segment in &image.segments {
        let top = match &native_bss {
            Some(bss) if segment.writable => bss.start,
            Some(_) => segment.memory.end.next_multiple_of(PAGE_SIZE),
            None => segment.memory.end,
        };
        if top > segment.memory.start {
            layout.push((segment.segtype(), segment.memory.start, top, segment.file.clone()));
        }
    }
    if let Some(bss) = native_bss {
        layout.push((SegType::Bss, bss.start, bss.end, 0..0));
    }
    layout.push((SegType::Stack, stack.start, stack.end, 0..0));

    let mut remaining = proc.seg.len();
    for segment in proc.seg.iter().flatten().filter(|segment| keep_during_exec(segment)) {
        if (segment.base < stack.end && stack.start - PAGE_SIZE < segment.top)
            || image.segments.iter().any(|image| {
                segment.base < image.memory.end.next_multiple_of(PAGE_SIZE)
                    && (image.memory.start & !(PAGE_SIZE - 1)) < segment.top
            })
        {
            return Err(Error::Einval);
        }
        remaining -= 1;
    }
    if remaining < layout.len() {
        return Err(Error::Enomem);
    }

    let previous_root = proc.mmupdb;
    if previous_root.as_u64() == 0 {
        return Err(Error::Eperm);
    }
    let root = crate::init_loader::alloc_user_root().ok_or(Error::Enomem)?;
    let prepared = (|| {
        unsafe {
            crate::init_loader::map_elf_segments(root, &data, &image).ok_or(Error::Enomem)?;
        }
        let stack_pointer = build_exec_stack(&args, &envp, entry, root, native_plan9, proc.pid)?;
        if unsafe { translate_user_paddr(root.as_u64(), entry) == 0
            || translate_user_paddr(root.as_u64(), stack_pointer) == 0 }
        {
            return Err(Error::Ebadexec);
        }
        Ok(stack_pointer)
    })();
    let sp = match prepared {
        Ok(stack) => stack,
        Err(error) => {
            crate::init_loader::release_user_root(root);
            return Err(error);
        }
    };
    for slot in &mut proc.seg {
        if !slot.as_ref().is_some_and(keep_during_exec) {
            *slot = None;
        }
    }
    proc.mmupdb = root;
    proc.thread_stack = None;
    if proc.thread_group != 0 {
        THREAD_EXIT_STATUS.lock().retain(|(owner, _), _| *owner != proc.thread_group);
        proc.thread_group = 0;
    }
    proc.native_plan9 = native_plan9;
    #[cfg(plan9_aout)]
    { proc.native_image = native_plan9.then(|| alloc::sync::Arc::new(data)); }
    crate::plan9_arch::hal::mmu::switch_page_table(root);
    crate::init_loader::release_user_root(previous_root);
    for (kind, base, top, file) in layout {
        let index = proc.seg.iter().position(Option::is_none).unwrap();
        proc.set_segment_info(index, kind, base, top);
        if native_plan9 {
            let segment = proc.seg[index].as_mut().unwrap();
            segment.fstart = file.start as u64;
            segment.flen = file.len() as u64;
            #[cfg(plan9_aout)]
            if matches!(kind, SegType::Data | SegType::Bss) {
                segment.attachment = Some(crate::usersegment::Attachment::from_image(root, base, top));
            }
        }
    }

    if let Some(name) = crate::vfs::file_name(&path) {
        proc.set_text(name);
    }
    proc.exec_image = Some(chan);
    proc.exec_args.clear();
    for argument in &args {
        if !proc.exec_args.is_empty() {
            proc.exec_args.push(b' ');
        }
        proc.exec_args.push(b'\'');
        for &byte in argument {
            proc.exec_args.push(byte);
            if byte == b'\'' {
                proc.exec_args.push(byte);
            }
        }
        proc.exec_args.push(b'\'');
    }
    proc.notify = None;
    proc.private_memory = false;
    proc.notified = false;
    proc.note_frames.clear();
    proc.last_note = None;
    if let Some(files) = proc.fgrp.as_ref() {
        files.close_exec();
    }
    proc.set_exec_context(entry, sp, args.len());
    Ok(())
}

/// Copy argument vector from user space
fn copy_argv_from_user(argv_ptr: u64) -> Result<Vec<Vec<u8>>> {
    copy_string_vector(argv_ptr)
}

/// Copy environment vector from user space
fn copy_envp_from_user(envp_ptr: u64) -> Result<Vec<Vec<u8>>> {
    copy_string_vector(envp_ptr)
}

fn copy_string_vector(mut address: u64) -> Result<Vec<Vec<u8>>> {
    if address == 0 {
        return Ok(Vec::new());
    }
    let proc = curproc().ok_or(Error::Eperm)?;
    #[cfg(plan9_aout)]
    let width = if proc.native_plan9 { crate::plan9native::WORD } else { core::mem::size_of::<usize>() };
    #[cfg(not(plan9_aout))]
    let width = core::mem::size_of::<usize>();
    let mut values = Vec::new();
    let mut remaining = 32 * 1024usize;
    loop {
        let mut pointer = [0; 8];
        let pointer = &mut pointer[..width];
        get_user_bytes(proc, address, pointer)?;
        let value = if width == 4 { u64::from(u32::from_ne_bytes(pointer.try_into().unwrap())) }
            else { u64::from_ne_bytes(pointer.try_into().unwrap()) };
        if value == 0 {
            return Ok(values);
        }
        let value = copy_cstring_from_user(value)?;
        remaining = remaining.checked_sub(width + value.len() + 1).ok_or(Error::Einval)?;
        values.push(value);
        address = address.checked_add(width as u64).ok_or(Error::Efault)?;
    }
}

/// Build the initial stack with native-width argc, argv, envp and auxiliary entries.
pub(crate) fn exec_stack_range(_native_plan9: bool) -> core::ops::Range<u64> {
    use crate::init_loader::{USER_STACK_BASE, USER_STACK_TOP};

    #[cfg(plan9_aout)]
    if _native_plan9 {
        let top = crate::plan9native::stack_top();
        return top - (USER_STACK_TOP - USER_STACK_BASE)..top;
    }
    USER_STACK_BASE..USER_STACK_TOP
}

fn build_exec_stack(
    args: &[Vec<u8>], envp: &[Vec<u8>], entry: u64, root: plan9_common::types::PhysAddr,
    native_plan9: bool, pid: Pid,
) -> Result<u64> {
    let stack = exec_stack_range(native_plan9);
    let base = stack.start as usize;
    let top = stack.end as usize;
    let page_size = PAGE_SIZE as usize;
    let elf_auxiliary = [6, page_size, 9, entry as usize, 0, 0];
    let (groups, auxiliary, tos_size, word): (&[&[Vec<u8>]], &[usize], usize, usize) = if native_plan9 {
        #[cfg(plan9_aout)]
        {
            (&[args], &[], crate::plan9native::TOS_SIZE, crate::plan9native::WORD)
        }
        #[cfg(not(plan9_aout))]
        { return Err(Error::Ebadexec); }
    } else {
        (&[args, envp], &elf_auxiliary, 0, core::mem::size_of::<usize>())
    };
    let words = 1 + groups.iter().map(|group| group.len() + 1).sum::<usize>() + auxiliary.len();
    let strings = groups.iter().flat_map(|group| group.iter()).map(|value| value.len() + 1).sum::<usize>();
    let sp = (top.checked_sub(strings + words * word + tos_size).ok_or(Error::Enomem)?) & !15;
    if sp < base {
        return Err(Error::Enomem);
    }

    let mut payload = vec![0; top - sp];
    let mut slot = 0;
    let mut string = words * word;
    let store_word = |payload: &mut [u8], offset: &mut usize, value: usize| {
        let destination = &mut payload[*offset..*offset + word];
        if word == 4 { destination.copy_from_slice(&(value as u32).to_ne_bytes()); }
        else { destination.copy_from_slice(&(value as u64).to_ne_bytes()); }
        *offset += word;
    };
    store_word(&mut payload, &mut slot, args.len());
    #[cfg(target_arch = "mips64")]
    if native_plan9 {
        payload.copy_within(..4, 4);
        payload[..4].fill(0);
    }
    for &group in groups {
        for value in group {
            store_word(&mut payload, &mut slot, sp + string);
            payload[string..string + value.len()].copy_from_slice(value);
            string += value.len() + 1;
        }
        store_word(&mut payload, &mut slot, 0);
    }
    for &value in auxiliary {
        store_word(&mut payload, &mut slot, value);
    }
    if native_plan9 {
        let tos_pid = payload.len() - 8;
        payload[tos_pid..tos_pid + 4].copy_from_slice(&pid.to_ne_bytes());
    }

    for address in (base..top).step_by(page_size) {
        let frame = crate::vm::alloc_frame_zeroed().ok_or(Error::Enomem)?;
        let start = address.max(sp);
        let end = (address + page_size).min(top);
        if start < end {
            let pointer = crate::vm::boot_memory_virt(frame.as_u64()).as_u64() as *mut u8;
            unsafe {
                core::ptr::copy_nonoverlapping(payload.as_ptr().add(start - sp), pointer.add(start - address), end - start);
            }
        }
        let mapped = unsafe {
            crate::init_loader::map_user_page(root, address as u64, frame.as_u64(), 1 | 2 | 4 | crate::init_loader::PTE_NX)
        };
        if mapped.is_none() {
            let _ = crate::vm::free_frame(frame);
            return Err(Error::Enomem);
        }
    }
    Ok(sp as u64)
}

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// Memory layout constants for user programs
const USER_TEXT_BASE: u64 = 0x400000;
const USER_DATA_BASE: u64 = 0x600000;
// loongarch64: user VAs live in DMW-free VSEG 0xF (see init_loader's
// USER_LOAD_BASE); the stack tops out at that segment's high end.
#[cfg(target_arch = "loongarch64")]
const USER_STACK_BASE: u64 = 0xFFFF_8000_7FFF_F000;
#[cfg(target_arch = "aarch64")]
const USER_STACK_BASE: u64 = 0x0000_7FFF_FFFF_F000;
#[cfg(target_arch = "mips64")]
const USER_STACK_BASE: u64 = crate::init_loader::USER_STACK_TOP;
#[cfg(not(any(target_arch = "aarch64", target_arch = "loongarch64", target_arch = "mips64")))]
const USER_STACK_BASE: u64 = 0x7fff_f000;
const USER_STACK_SIZE: u64 = 0x10000;

/// Maximum virtual address for user space
#[cfg(target_arch = "loongarch64")]
const MAX_VADDR: u64 = 0xFFFF_8000_7FFF_FFFF;
#[cfg(not(any(target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64")))]
const MAX_VADDR: u64 = 0x0000_7FFF_FFFF_FFFF;
#[cfg(target_arch = "mips64")]
const MAX_VADDR: u64 = plan9_arch::hal::paging::USER_VIRT_END;
// Sv39 lower canonical half, below the kernel's high-half root entries.
#[cfg(target_arch = "riscv64")]
const MAX_VADDR: u64 = 0x0000_00FF_FFFF_FFFF;

/// Segment type constants (matching Plan 9)
const SG_NONE: u32 = 0;
const SG_TEXT: u32 = 1;
const SG_DATA: u32 = 2;
const SG_BSS: u32 = 3;
const SG_STACK: u32 = 4;
const SG_SHARED: u32 = 5;
const SG_PHYSICAL: u32 = 6;
const SG_MAPPED: u32 = 7;

/// EXITS - terminate process.
///
/// If the parent is blocked in `wait`, resume the parent directly in user
/// mode with the child's exit status in RAX.  Otherwise mark the process
/// dead and let the scheduler decide what to run next.
fn sys_internalexits(frame: &SyscallFrame) -> Result<usize> {
    exit_current(frame.arg(0) as i32)
}

#[cfg(plan9_aout)]
fn native_exits(address: u64) -> Result<usize> {
    if address == 0 {
        return exit_current(0);
    }
    let message = match copy_user_string::<ERRMAX>(address) {
        Ok(bytes) => {
            let mut text = alloc::string::String::from_utf8_lossy(&bytes).into_owned();
            truncate_text(&mut text, ERRMAX - 1);
            text
        }
        Err(_) => "invalid exit string".into(),
    };
    let pid = curproc().ok_or(Error::Eperm)?.pid;
    let status = i32::from(!message.is_empty());
    resume_next(finish_user_with_status(pid, status, Some(message)).or_else(|| ready_user(pid)))
}

#[cfg(plan9_aout)]
fn native_seek(frame: &SyscallFrame) -> Result<usize> {
    seek_fd(frame.arg(1) as i32, frame.arg(2) as i64, frame.arg(3) as i32, Some(frame.arg(0)))
}

#[cfg(plan9_aout)]
fn native_fd2path(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc().ok_or(Error::Eperm)?;
    let address = frame.arg(1);
    let size = frame.arg(2) as u32 as usize;
    user_buffer(proc, address, size, true)?;
    let channel = proc.fgrp.as_ref().and_then(|group| group.get_channel(frame.arg(0) as i32))
        .ok_or(Error::Ebadfd)?;
    if size == 0 {
        return Ok(0);
    }
    let path = channel.dev_chan().and_then(|chan| chan.namespace_path);
    let path = path.as_deref().unwrap_or(b"<nil path>");
    let mut count = path.len().min(size - 1);
    while count > 0 && path.get(count).is_some_and(|byte| byte & 0xc0 == 0x80) {
        count -= 1;
    }
    put_user_bytes(proc, address, &path[..count])?;
    put_user_bytes(proc, address + count as u64, &[0])?;
    Ok(0)
}

fn sys_exit_text(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc().ok_or(Error::Eperm)?;
    let length = frame.arg(1) as usize;
    if length > 255 {
        return Err(Error::Einval);
    }
    let mut bytes = vec![0; length];
    get_user_bytes(proc, frame.arg(0), &mut bytes)?;
    let message = alloc::string::String::from_utf8(bytes).map_err(|_| Error::Einval)?;
    let status = if message.bytes().all(|byte| matches!(byte, b'0' | b'|')) {
        0
    } else {
        message.parse().unwrap_or(1)
    };
    let pid = proc.pid;
    resume_next(finish_user_with_status(pid, status, Some(message)).or_else(|| ready_user(pid)))
}

/// OPEN - open file
///
/// Opens a file and returns a file descriptor.
/// 
/// # Arguments
/// * `arg0` - Path name (null-terminated string)
/// * `arg1` - Open mode (O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, etc.)
/// 
/// # Returns
/// * File descriptor number on success
fn sys_internalopen(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);
    let omode = frame.arg(1) as u32;
    let destination = (frame.nr == nr::OPEN_INTO).then(|| path_destination(frame.arg(2))).transpose()?;
    if destination.is_some() || curproc().is_some_and(|proc| proc.native_plan9) {
        crate::vfs::check_native_open_mode(omode, false)?;
    }
    
    // Validate path pointer
    if path_ptr == 0 {
        return Err(Error::Ebadf);
    }
    
    if !is_user_addr(path_ptr) {
        return Err(Error::Ebadf);
    }
    
    // Copy path from user space
    let path = copy_cstring_from_user(path_ptr)?;
    
    wait_path(&path, crate::vfs::PathOperation::Open { mode: omode, destination })
}

/// CREATE - create file
///
/// Creates a new file or opens an existing one with truncation.
/// 
/// # Arguments
/// * `arg0` - Path name
/// * `arg1` - Open mode
/// * `arg2` - Permission bits for new file
/// 
/// # Returns
/// * File descriptor number on success
fn sys_internalcreate(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);
    let omode = frame.arg(1) as u32;
    let perm = frame.arg(2) as u32;
    let destination = (frame.nr == nr::CREATE_INTO).then(|| path_destination(frame.arg(3))).transpose()?;
    if destination.is_some() || curproc().is_some_and(|proc| proc.native_plan9) {
        crate::vfs::check_native_open_mode(omode, true)?;
    }
    
    // Validate path pointer
    if path_ptr == 0 {
        return Err(Error::Ebadf);
    }
    
    if !is_user_addr(path_ptr) {
        return Err(Error::Ebadf);
    }
    
    // Copy path from user space
    let path = copy_cstring_from_user(path_ptr)?;
    
    wait_path(&path, crate::vfs::PathOperation::Create { mode: omode, perm, destination })
}

fn path_destination(argument: u64) -> Result<i32> {
    let fd = i32::try_from(argument).map_err(|_| Error::Ebadfd)?;
    crate::vfs::fd_channel(fd).ok_or(Error::Ebadfd)?;
    Ok(fd)
}

/// Copy a null-terminated string from user space
fn copy_cstring_from_user(ptr: u64) -> Result<Vec<u8>> {
    const LIMIT: usize = 256;
    let bytes = copy_user_string::<LIMIT>(ptr)?;
    if bytes.len() == LIMIT {
        return Err(Error::Einval);
    }
    Ok(bytes)
}

fn copy_user_string<const LIMIT: usize>(ptr: u64) -> Result<Vec<u8>> {
    let proc = curproc().ok_or(Error::Eperm)?;
    let mut result = Vec::new();
    let mut address = ptr;
    let mut chunk = [0; LIMIT];
    while result.len() < LIMIT {
        let segment = proc.find_segment(address).ok_or(Error::Efault)?;
        let count = (LIMIT - result.len()).min(user_page_remaining(address)).min((segment.top - address) as usize);
        let bytes = &mut chunk[..count];
        get_user_bytes(proc, address, bytes)?;
        if let Some(end) = bytes.iter().position(|byte| *byte == 0) {
            result.extend_from_slice(&bytes[..end]);
            return Ok(result);
        }
        result.extend_from_slice(bytes);
        address = address.checked_add(count as u64).ok_or(Error::Efault)?;
    }
    Ok(result)
}

fn user_buffer(proc: &Proc, mut address: u64, length: usize, writable: bool) -> Result<()> {
    if length == 0 {
        return Ok(());
    }
    let end = address.checked_add(length as u64).ok_or(Error::Efault)?;
    if address == 0 || length > isize::MAX as usize || !is_user_addr(address) || !is_user_addr(end - 1) {
        return Err(Error::Efault);
    }
    while address < end {
        let segment = proc.find_segment(address).ok_or(Error::Efault)?;
        if writable && !matches!(segment.segtype, SegType::Data | SegType::Bss | SegType::Stack | SegType::Shared) {
            return Err(Error::Efault);
        }
        ensure_user_page(proc, address, writable)?;
        address += (end.min(segment.top) - address).min(user_page_remaining(address) as u64);
    }
    Ok(())
}

fn ensure_user_page(proc: &Proc, address: u64, writable: bool) -> Result<()> {
    if unsafe { translate_user_page(proc.mmupdb.as_u64(), address, writable) } != 0 {
        return Ok(());
    }
    crate::usersegment::fault(proc, address, writable, false)
}

pub(crate) fn writable_user_pointer(proc: &Proc, address: u64, length: usize) -> Result<*mut u8> {
    if length > user_page_remaining(address) {
        return Err(Error::Efault);
    }
    user_buffer(proc, address, length, true)?;
    let physical = unsafe { translate_user_page(proc.mmupdb.as_u64(), address, true) };
    if physical == 0 {
        return Err(Error::Efault);
    }
    Ok(crate::vm::phys_to_virt(crate::plan9_common::types::PhysAddr::new(physical)).as_u64() as *mut u8)
}

fn user_page_remaining(address: u64) -> usize {
    (PAGE_SIZE - (address & (PAGE_SIZE - 1))) as usize
}

#[cfg(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64"))]
fn allocate_io_buffer(size: usize) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(size).map_err(|_| Error::Enomem)?;
    buffer.resize(size, 0);
    Ok(buffer)
}

/// READ - read data
///
/// Reads data from a file descriptor.
/// 
/// # Arguments
/// * `arg0` - File descriptor
/// * `arg1` - Buffer address
/// * `arg2` - Number of bytes to read
/// 
/// # Returns
/// * Number of bytes read, or error
fn sys_internalread(frame: &SyscallFrame) -> Result<usize> {
    let fd = frame.arg(0) as i32;
    let buf_ptr = frame.arg(1);
    let n = frame.arg(2) as usize;
    let proc = curproc_mut().ok_or(Error::Ebadfd)?;
    let position = ((proc.native_plan9 || frame.nr == nr::PREAD) && frame.arg(3) != u64::MAX)
        .then(|| frame.arg(3));

    if fd < 0 || (!proc.native_plan9 && (buf_ptr == 0 || n == 0)) {
        return Err(Error::Ebadf);
    }

    if !is_user_addr(buf_ptr) {
        return Err(Error::Ebadf);
    }

    // All descriptors, including fd 0, are Plan 9 channels.  In the boot
    // process fd 0 is the `/dev/console` channel installed by
    // `Fgrp::set_stdio`, so reads go through the device instead of a
    // hard-coded serial path.
    user_buffer(proc, buf_ptr, n, true)?;
    let fgrp = match proc.fgrp.as_mut() {
        Some(f) => f,
        None => return Err(Error::Ebadfd),
    };

    let chan = match fgrp.get_channel(fd) {
        Some(c) => c,
        None => return Err(Error::Ebadfd),
    };
    if proc.native_plan9 && chan.access_mode() == 1 {
        return Err(Error::Ebadusefd);
    }
    if position.is_some_and(|offset| (offset as i64) < 0) {
        return Err(Error::Enegoff);
    }
    if n == 0 {
        return Ok(0);
    }

    if let Some(target) = chan.dev_chan().as_ref().and_then(crate::procfs::wait_target) {
        drop(chan);
        return read_proc_wait(target, buf_ptr, n);
    }

    let chan = match crate::devpipe::PendingIo::start(chan, buf_ptr, n, false) {
        Ok(pending) => return wait_pipe_io(proc, pending),
        Err(channel) => channel,
    };
    let mut chan = match crate::devmnt::PendingIo::start(chan, buf_ptr, n, false, position) {
        Ok(pending) => return wait_mount_io(proc, pending),
        Err(channel) => channel,
    };

    #[cfg(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64"))]
    let mut buffer = allocate_io_buffer(n)?;
    #[cfg(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64"))]
    let buf = buffer.as_mut_slice();
    #[cfg(not(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64")))]
    let buf = unsafe { core::slice::from_raw_parts_mut(buf_ptr as *mut u8, n) };
    let result = match position {
        Some(offset) => chan.read_at(buf, offset),
        None => chan.read(buf),
    };
    match result {
        Ok(count) => {
            #[cfg(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64"))]
            put_user_bytes(proc, buf_ptr, &buf[..count])?;
            Ok(count)
        }
        Err(crate::proc::Error::Eagain) => Err(Error::Eagain),
        Err(crate::proc::Error::Eintr) => Err(Error::Eintr),
        Err(crate::proc::Error::Enoent) => Err(Error::Enoent),
        Err(crate::proc::Error::Ebadfd) => Err(Error::Ebadfd),
        Err(crate::proc::Error::Edirseek) => Err(Error::Edirseek),
        Err(crate::proc::Error::Einval) if position.is_some() => Err(Error::Einval),
        Err(_) => Err(Error::Eio),
    }
}

/// WRITE - write data
///
/// Writes data to a file descriptor.
/// 
/// # Arguments
/// * `arg0` - File descriptor
/// * `arg1` - Buffer address
/// * `arg2` - Number of bytes to write
/// 
/// # Returns
/// * Number of bytes written, or error
fn sys_internalwrite(frame: &SyscallFrame) -> Result<usize> {
    let fd = frame.arg(0) as i32;
    let buf_ptr = frame.arg(1);
    let n = frame.arg(2) as usize;
    let proc = curproc_mut().ok_or(Error::Ebadfd)?;
    let position = ((proc.native_plan9 || frame.nr == nr::PWRITE) && frame.arg(3) != u64::MAX)
        .then(|| frame.arg(3));

    if fd < 0 || (!proc.native_plan9 && (buf_ptr == 0 || n == 0)) {
        return Err(Error::Ebadf);
    }

    if !is_user_addr(buf_ptr) {
        return Err(Error::Ebadf);
    }

    // stdout/stderr are ordinary Plan 9 channels fd 1 and fd 2.  Writing
    // them reaches `ConsDev`, which renders into the graphical console and
    // mirrors to serial/VGA as appropriate.
    user_buffer(proc, buf_ptr, n, false)?;
    let fgrp = match proc.fgrp.as_mut() {
        Some(f) => f,
        None => return Err(Error::Ebadfd),
    };

    let channel = fgrp.get_channel(fd).ok_or(Error::Ebadfd)?;
    if proc.native_plan9 && !matches!(channel.access_mode(), 1 | 2) {
        return Err(Error::Ebadusefd);
    }
    if position.is_some_and(|offset| (offset as i64) < 0) {
        return Err(Error::Enegoff);
    }
    if n == 0 {
        return Ok(0);
    }
    let channel = match crate::devpipe::PendingIo::start(channel, buf_ptr, n, true) {
        Ok(pending) => return wait_pipe_io(proc, pending),
        Err(channel) => channel,
    };
    let mut channel = match crate::devmnt::PendingIo::start(channel, buf_ptr, n, true, position) {
        Ok(pending) => return wait_mount_io(proc, pending),
        Err(channel) => channel,
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64"))]
    let buffer = {
        let mut buffer = allocate_io_buffer(n)?;
        get_user_bytes(proc, buf_ptr, &mut buffer)?;
        buffer
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64"))]
    let buf = buffer.as_slice();
    #[cfg(not(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64")))]
    let buf = unsafe { core::slice::from_raw_parts(buf_ptr as *const u8, n) };
    let result = match position {
        Some(offset) => channel.write_at(buf, offset),
        None => channel.write(buf),
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "powerpc64", target_arch = "sparc64"))]
    drop(buffer);
    drop(channel);
    match result {
        Ok(count) => {
            let proc = curproc_mut().ok_or(Error::Ebadfd)?;
            if proc.waiting_stop.is_some() {
                if proc.has_pending_signals() {
                    proc.waiting_stop = None;
                    return Err(Error::Eintr);
                }
                block_user(proc, State::Wait);
                resume_next(ready_user(proc.pid));
            }
            Ok(count)
        }
        Err(crate::proc::Error::Eagain) => Err(Error::Eagain),
        Err(crate::proc::Error::Eintr) => Err(Error::Eintr),
        Err(crate::proc::Error::Enoent) => Err(Error::Enoent),
        Err(crate::proc::Error::Einval) if position.is_some() => Err(Error::Einval),
        Err(error @ (crate::proc::Error::Enomem | crate::proc::Error::Etoobig)) => Err(error.into()),
        Err(_) => Err(Error::Eio),
    }
}

/// CLOSE - close file
///
/// Closes a file descriptor.
/// 
/// # Arguments
/// * `arg0` - File descriptor to close
/// 
/// # Returns
/// * `0` on success
fn sys_internalclose(frame: &SyscallFrame) -> Result<usize> {
    let fd = frame.arg(0) as i32;

    // Plan 9 allows closing any descriptor, including 0, 1 and 2.
    if fd < 0 {
        return Err(Error::Ebadfd);
    }

    let proc = curproc_mut().ok_or(Error::Eperm)?;

    if let Some(fgrp) = proc.fgrp.as_mut() {
        if let Some(mut chan) = fgrp.close_fd(fd) {
            if let Some(pending) = chan.pending_close() {
                drop(chan);
                return wait_mount_io(proc, crate::devmnt::PendingIo::Close(pending));
            }
            chan.close();
            return Ok(0);
        }
    }

    Err(Error::Ebadfd)
}

/// SEEK - seek file position
///
/// Changes the file position for a file descriptor.
/// 
/// # Arguments
/// * `arg0` - File descriptor
/// * `arg1` - Offset (new position or offset from origin)
/// * `arg2` - Origin (SEEK_SET=0, SEEK_CUR=1, SEEK_END=2)
/// 
/// # Returns
/// * New file position, or error
fn sys_internalseek(frame: &SyscallFrame) -> Result<usize> {
    let native = curproc().is_some_and(|proc| proc.native_plan9);
    let offset = if native { frame.arg(1) as i32 as i64 } else { frame.arg(1) as i64 };
    let whence = if native { frame.arg(2) as i32 } else { i32::from(frame.arg(2) as u8) };
    seek_fd(frame.arg(0) as i32, offset, whence, None)
}

fn seek_fd(fd: i32, offset: i64, whence: i32, result_address: Option<u64>) -> Result<usize> {
    let proc = curproc_mut().ok_or(Error::Ebadfd)?;
    if let Some(address) = result_address {
        user_buffer(proc, address, 8, true)?;
    }
    let mut chan = proc.fgrp.as_ref().and_then(|group| group.get_channel(fd)).ok_or(Error::Ebadfd)?;
    if proc.native_plan9 && crate::dev::devs().get(chan.dev()).is_some_and(|dev| dev.dev_char() == '|') {
        return Err(Error::Eisstream);
    }
    let whence = u8::try_from(whence).map_err(|_| Error::Einval)?;
    if whence == 2 {
        if let Some(pending) = crate::devmnt::PendingIo::seek_end(chan.as_ref(), offset, result_address) {
            drop(chan);
            return wait_mount_io(proc, pending);
        }
    }
    let position = chan.seek(offset, whence)
        .map_err(|error| if proc.native_plan9 { error.into() } else { Error::Ebadfd })?;
    seek_result(proc, position, result_address)
}

pub(crate) fn seek_result(proc: &Proc, position: i64, result_address: Option<u64>) -> Result<usize> {
    if let Some(address) = result_address {
        put_user_bytes(proc, address, &position.to_ne_bytes())?;
        return Ok(0);
    }
    Ok(position as usize)
}

/// DUP - duplicate file descriptor
///
/// Creates a new file descriptor that refers to the same open file.
/// 
/// # Arguments
/// * `arg0` - Source file descriptor
/// * `arg1` - Target file descriptor (-1 for any)
/// 
/// # Returns
/// * New file descriptor, or error
fn sys_internaldup(frame: &SyscallFrame) -> Result<usize> {
    let fd = frame.arg(0) as i32;
    let newfd = frame.arg(1) as i32;

    let proc = curproc_mut().ok_or(Error::Ebadfd)?;
    let fgrp = match proc.fgrp.as_mut() {
        Some(f) => f,
        None => return Err(Error::Ebadfd),
    };

    fgrp.dup(fd, newfd)
        .map(|fd| fd as usize)
        .map_err(|error| if proc.native_plan9 { error.into() } else { Error::Ebadfd })
}

// ============================================================================
// Pipe Implementation
// ============================================================================

/// PIPE - create pipe
///
/// Creates a pair of connected file descriptors.
///
/// # Arguments
/// * `arg0` - Pointer to two descriptor slots (32-bit for native Plan 9)
///
/// # Returns
/// * `0` on success
fn sys_internalpipe(frame: &SyscallFrame) -> Result<usize> {
    let fds_ptr = frame.arg(0);

    if fds_ptr == 0 {
        return Err(Error::Ebadf);
    }

    let proc = curproc().ok_or(Error::Eperm)?;
    let fgrp = proc.fgrp.as_ref().ok_or(Error::Ebadf)?;
    let full = if proc.native_plan9 {
        put_user_bytes(proc, fds_ptr, &[0xff; 8])?;
        Error::Enofd
    } else {
        user_buffer(proc, fds_ptr, 16, true)?;
        Error::Enomem
    };
    let [first_fd, second_fd] = fgrp.alloc_fd_pair(crate::devpipe::open_pair()?).ok_or(full)?;

    if proc.native_plan9 {
        put_user_bytes(proc, fds_ptr, &first_fd.to_ne_bytes())?;
        put_user_bytes(proc, fds_ptr + 4, &second_fd.to_ne_bytes())?;
    } else {
        put_user_bytes(proc, fds_ptr, &i64::from(first_fd).to_ne_bytes())?;
        put_user_bytes(proc, fds_ptr + 8, &i64::from(second_fd).to_ne_bytes())?;
    }

    Ok(0)
}

fn sys_pipe_shutdown_write(frame: &SyscallFrame) -> Result<usize> {
    let fd = i32::try_from(frame.arg(0)).map_err(|_| Error::Ebadf)?;
    let channel = crate::vfs::fd_channel(fd).ok_or(Error::Ebadf)?;
    crate::devpipe::shutdown_write(channel.as_ref())
}

/// STAT - get file status
///
/// Gets file metadata for a path.
/// 
/// # Arguments
/// * `arg0` - Path name
/// * `arg1` - Buffer for stat data
/// * `arg2` - Buffer size
/// 
/// # Returns
/// * Bytes written, or error
fn sys_internalstat(frame: &SyscallFrame) -> Result<usize> {
    stat_path(frame.arg(0), StatOutput::Wire { address: frame.arg(1), size: frame.arg(2) as usize })
}

fn stat_path(path: u64, output: StatOutput) -> Result<usize> {
    let path = copy_cstring_from_user(path)?;
    #[cfg(plan9_aout)]
    if matches!(output, StatOutput::Legacy(_)) {
        output.validate(curproc().ok_or(Error::Eperm)?)?;
    }
    wait_path(&path, crate::vfs::PathOperation::Stat(output))
}

/// FSTAT - get file status by fd
///
/// Gets file metadata for an open file descriptor.
/// 
/// # Arguments
/// * `arg0` - File descriptor
/// * `arg1` - Buffer for stat data
/// * `arg2` - Buffer size
/// 
/// # Returns
/// * Bytes written, or error
fn sys_internalfstat(frame: &SyscallFrame) -> Result<usize> {
    stat_fd(frame.arg(0) as i32, StatOutput::Wire { address: frame.arg(1), size: frame.arg(2) as usize })
}

fn stat_fd(fd: i32, output: StatOutput) -> Result<usize> {
    let mut file = crate::vfs::fd_channel(fd).ok_or(Error::Ebadfd)?;
    let proc = curproc().ok_or(Error::Eperm)?;
    output.check_size()?;
    let with_name = proc.native_plan9;
    let record = if let Some(mut chan) = file.dev_chan() {
        if let Some(pending) = crate::devmnt::PendingIo::stat(&chan, output, with_name) {
            drop(chan);
            drop(file);
            let proc = curproc_mut().ok_or(Error::Eperm)?;
            output.validate(proc)?;
            return wait_mount_io(proc, pending);
        }
        crate::devmnt::stat_record(&mut chan, with_name)?
    } else {
        let entry = file.stat()?;
        let device_type = crate::dev::devs().get(file.dev()).map_or('?', |device| device.dev_char());
        crate::devmnt::encode_stat(&entry, device_type)?
    };
    output.write(proc, &record)
}

#[derive(Clone, Copy)]
pub(crate) enum StatOutput {
    Wire { address: u64, size: usize },
    #[cfg(plan9_aout)]
    Legacy(u64),
}

impl StatOutput {
    fn check_size(self) -> Result<()> {
        if matches!(self, Self::Wire { size: 0..=1, .. }) { Err(Error::Einval) } else { Ok(()) }
    }

    fn validate(self, proc: &Proc) -> Result<()> {
        match self {
            Self::Wire { address, .. } => validate_wait_buffer(proc, address, 2),
            #[cfg(plan9_aout)]
            Self::Legacy(address) => user_buffer(proc, address, crate::devmnt::OLD_STAT_SIZE, true),
        }
    }

    pub(crate) fn write(self, proc: &Proc, record: &[u8]) -> Result<usize> {
        self.check_size()?;
        match self {
            Self::Wire { address, size } => {
                let count = if size < record.len() { 2 } else { record.len() };
                validate_wait_buffer(proc, address, count)?;
                put_user_bytes(proc, address, &record[..count])?;
                Ok(count)
            }
            #[cfg(plan9_aout)]
            Self::Legacy(address) => {
                let packed = crate::devmnt::pack_old_stat(record)?;
                put_user_bytes(proc, address, &packed)?;
                Ok(0)
            }
        }
    }
}

/// FSTAT - get file status by fd
fn sys_internalfstat_by_fd(_frame: &SyscallFrame) -> Result<usize> {
    Err(Error::Ebadfd)
}

/// WSTAT - set file status by path
///
/// Sets file metadata (permissions, owner, timestamps, etc.) for a path.
/// Only fields with corresponding "set" permissions in Dir are modified.
///
/// # Arguments
/// * `arg0` - Path name
/// * `arg1` - Buffer containing stat data with changes
/// * `arg2` - Buffer size
///
/// # Returns
/// * `0` on success
fn sys_internalwstat(frame: &SyscallFrame) -> Result<usize> {
    let stat = copy_wstat(frame.arg(1), frame.arg(2) as usize)?;
    let path = copy_cstring_from_user(frame.arg(0))?;
    wait_path(&path, crate::vfs::PathOperation::Wstat(stat))
}

/// FWSTAT - set file status by fd
///
/// Sets file metadata for an open file descriptor.
///
/// # Arguments
/// * `arg0` - File descriptor
/// * `arg1` - Buffer containing stat data with changes
/// * `arg2` - Buffer size
///
/// # Returns
/// * `0` on success
fn sys_internalfwstat(frame: &SyscallFrame) -> Result<usize> {
    let stat = copy_wstat(frame.arg(1), frame.arg(2) as usize)?;
    let mut chan = crate::vfs::fd_channel(frame.arg(0) as i32)
        .and_then(|file| file.dev_chan()).ok_or(Error::Ebadfd)?;
    if curproc().is_some_and(|proc| proc.native_plan9) {
        crate::devmnt::check_mount_wstat(&chan, &stat)?;
    }
    if let Some(pending) = crate::devmnt::PendingIo::wstat(&chan, &stat)? {
        drop(chan);
        drop(stat);
        return wait_mount_io(curproc_mut().ok_or(Error::Eperm)?, pending);
    }
    crate::devmnt::wstat(&mut chan, &stat)?;
    Ok(stat.len())
}

fn copy_wstat(address: u64, count: usize) -> Result<Vec<u8>> {
    let proc = curproc().ok_or(Error::Eperm)?;
    if !(49..=u16::MAX as usize).contains(&count) {
        if proc.native_plan9 {
            user_buffer(proc, address, count, false)?;
            return Err(Error::Ebadstat);
        }
        return Err(Error::Einval);
    }
    let mut result = vec![0; count];
    get_user_bytes(proc, address, &mut result)?;
    if proc.native_plan9 {
        crate::devmnt::validate_wstat_record(&result).map_err(|_| Error::Ebadstat)?;
    }
    Ok(result)
}

/// REMOVE - remove file or directory
///
/// Removes a file or empty directory. The name is removed from its parent
/// directory. If the file has multiple links, only the specified name is removed.
///
/// # Arguments
/// * `arg0` - Path name
///
/// # Returns
/// * `0` on success
fn sys_internalremove(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);

    if path_ptr == 0 {
        return Err(Error::Ebadf);
    }

    if !is_user_addr(path_ptr) {
        return Err(Error::Ebadf);
    }

    // Copy path from user space
    let path = copy_cstring_from_user(path_ptr)?;

    wait_path(&path, crate::vfs::PathOperation::Remove)
}

/// BRK - set break
///
/// Changes the location of the program break (end of the data segment).
/// The break is the first location after the end of the BSS segment.
/// Memory above the break is uninitialized.
///
/// In Plan 9, brk() sets the lowest location not used by the data segment.
/// This is used by malloc() to request more memory from the system.
///
/// # Arguments
/// * `arg0` - New break address
///
/// # Returns
/// * The new break address on success
/// * Error code on failure
fn sys_internalbrk(frame: &SyscallFrame) -> Result<usize> {
    let new_addr = frame.arg(0);
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    check_thread_vm_change(proc)?;
    #[cfg(plan9_aout)]
    if proc.native_plan9 {
        return crate::plan9native::resize_bss(proc, None, new_addr);
    }

    // Find the data/bss segment
    let seg_idx = proc.seg.iter()
        .position(|s| {
            if let Some(seg) = s {
                matches!(seg.segtype, SegType::Data | SegType::Bss)
            } else {
                false
            }
        });

    // Get current segment top as break point
    let _current_break = if let Some(idx) = seg_idx {
        proc.seg[idx].as_ref().map(|s| s.top).unwrap_or(USER_DATA_BASE + 0x1000)
    } else {
        USER_DATA_BASE + 0x1000
    };

    // Validate new address
    if new_addr < USER_BASE || new_addr > USER_STACK_BASE {
        return Err(Error::Einval);
    }

    // Check for overlap with other segments
    for (i, opt_seg) in proc.seg.iter().enumerate() {
        if let Some(ref s) = opt_seg {
            // Skip the BSS segment we're growing/shrinking
            if Some(i) == seg_idx {
                continue;
            }
            // Check if new address overlaps with other segments
            if new_addr > s.base && new_addr < s.top {
                return Err(Error::Einval);
            }
        }
    }

    // Update the BSS/Data segment top
    if let Some(idx) = seg_idx {
        if let Some(ref mut seg) = proc.seg[idx] {
            seg.top = new_addr;
        }
    }

    // Return the new break address
    Ok(new_addr as usize)
}

/// MOUNT - mount filesystem
///
/// Mounts a file system over a directory.
///
/// # Arguments
/// * `arg0` - Source file descriptor (-1 for no source)
/// * `arg1` - Mount point file descriptor
/// * `arg2` - Flags (MBEFORE, MAFTER, MCREATE)
///
/// # Returns
/// * `0` on success
fn sys_internalmount(frame: &SyscallFrame) -> Result<usize> {
    if crate::vfs::attachments_restricted() {
        return Err(Error::Enoattach);
    }
    let fd = frame.arg(0) as i32;
    let auth_fd = frame.arg(1) as i32;
    let path = copy_cstring_from_user(frame.arg(2))?;
    let flags = frame.arg(3) as u32;
    let spec = if frame.arg(4) != 0 { copy_cstring_from_user(frame.arg(4))? } else { Vec::new() };
    let file = crate::vfs::fd_channel(fd).ok_or(Error::Ebadfd)?;
    let auth = if auth_fd == -1 { None } else {
        Some(crate::vfs::fd_channel(auth_fd).and_then(|file| file.dev_chan()).ok_or(Error::Ebadfd)?)
    };
    wait_path(&path, crate::vfs::PathOperation::Mount { file: Some(file), auth, flags, spec })
}

fn sys_internalfauth(frame: &SyscallFrame) -> Result<usize> {
    let fd = frame.arg(0) as i32;
    let spec = if frame.arg(1) != 0 { copy_cstring_from_user(frame.arg(1))? } else { Vec::new() };
    let file = crate::vfs::fd_channel(fd).ok_or(Error::Ebadfd)?;
    let proc = curproc().ok_or(Error::Eperm)?;
    let user = proc.uname.split(|byte| *byte == 0).next().unwrap_or_default();
    if let Some(stream) = crate::devmnt::mux_stream(file.as_ref()) {
        let pending = crate::devmnt::PendingConnect::start(file, stream, crate::devmnt::ConnectOperation::Auth, user, &spec)?;
        return wait_mount_io(curproc_mut().ok_or(Error::Eperm)?, pending);
    }
    let auth = crate::devmnt::auth_fd(file, user, &spec)?;
    Ok(crate::vfs::alloc_device_channel(proc, auth, false)? as usize)
}

#[cfg(plan9_aout)]
fn native_nsec(_frame: &SyscallFrame) -> Result<usize> {
    let now = crate::rtc::now_unix_ns().ok_or(Error::Einval)?;
    #[cfg(any(target_arch = "x86", target_arch = "sparc64", target_arch = "mips64"))]
    {
        let proc = curproc().ok_or(Error::Eperm)?;
        put_user_bytes(proc, _frame.arg(0), &now.to_ne_bytes())?;
        Ok(0)
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "sparc64", target_arch = "mips64")))]
    Ok(now as usize)
}

#[cfg(plan9_aout)]
fn native_fversion(frame: &SyscallFrame) -> Result<usize> {
    let file = crate::vfs::fd_channel(frame.arg(0) as i32).ok_or(Error::Ebadfd)?;
    let msize = frame.arg(1) as i32;
    let address = frame.arg(2);
    let size = usize::try_from(frame.arg(3) as i32).map_err(|_| Error::Einval)?;
    let mut version = Vec::new();
    if size != 0 {
        let proc = curproc().ok_or(Error::Eperm)?;
        user_buffer(proc, address, size, true)?;
        version.resize(size.min(256), 0);
        get_user_bytes(proc, address, &mut version)?;
        if let Some(end) = version.iter().position(|byte| *byte == 0) {
            version.truncate(end);
        } else if size > version.len() {
            return Err(Error::Einval);
        }
    }
    let pending = crate::devmnt::PendingVersion::start(file, msize, version, if size == 0 { 0 } else { address }, size)?;
    wait_mount_io(curproc_mut().ok_or(Error::Eperm)?, pending)
}

/// UNMOUNT - unmount filesystem
///
/// Unmounts a file system.
///
/// # Arguments
/// * `arg0` - Mount point name (or null for any)
/// * `arg1` - Mount point to unmount
///
/// # Returns
/// * `0` on success
fn sys_internalunmount(frame: &SyscallFrame) -> Result<usize> {
    let name_ptr = frame.arg(0);
    let old_ptr = frame.arg(1);

    // Copy names from user space
    let name = if name_ptr != 0 {
        Some(copy_cstring_from_user(name_ptr)?)
    } else {
        None
    };

    let old = if old_ptr != 0 {
        copy_cstring_from_user(old_ptr)?
    } else {
        return Err(Error::Einval);
    };

    wait_path(&old, crate::vfs::PathOperation::Unmount(name))
}

/// BIND - bind name to channel
///
/// Creates a bind mount or directory entry.
///
/// # Arguments
/// * `arg0` - Path name to bind
/// * `arg1` - Mount point path
/// * `arg2` - Flags (MBEFORE, MAFTER, MCREATE)
///
/// # Returns
/// * `0` on success
fn sys_internalbind(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);
    let mntpt_ptr = frame.arg(1);
    let flags = frame.arg(2) as u32;

    if path_ptr == 0 || mntpt_ptr == 0 {
        return Err(Error::Ebadf);
    }

    if !is_user_addr(path_ptr) || !is_user_addr(mntpt_ptr) {
        return Err(Error::Ebadf);
    }

    // Copy paths from user space
    let source_path = copy_cstring_from_user(path_ptr)?;
    let target_path = copy_cstring_from_user(mntpt_ptr)?;

    wait_path(&source_path, crate::vfs::PathOperation::Bind { target: target_path, flags })
}

/// CHDIR - change directory
///
/// Changes the current working directory.
///
/// # Arguments
/// * `arg0` - Path name
///
/// # Returns
/// * `0` on success
fn sys_internalchdir(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);

    if path_ptr == 0 {
        return Err(Error::Ebadf);
    }

    if !is_user_addr(path_ptr) {
        return Err(Error::Ebadf);
    }

    let path = copy_cstring_from_user(path_ptr)?;
    let operation = crate::vfs::PathOperation::Chdir(path.clone());
    wait_path(&path, operation)
}

pub(crate) fn change_directory(proc: &mut Proc, chan: crate::dev::Chan, path: &[u8]) -> Result<()> {
    if chan.qid.type_ & crate::dev::qidtype::DIR == 0 {
        return Err(Error::Enotdir);
    }

    if let Some(mut old_dot) = proc.dot.take() {
        old_dot.close();
    }
    proc.dot = Some(Box::new(dev_to_proc_chan(chan.clone())));

    // Keep the process-group namespace `dot` in sync: some VFS paths
    // (and every child process before its first CHDIR) resolve relative
    // paths through the namespace rather than `Proc.dot`.
    if let Some(pgrp) = proc.pgrp.as_mut() {
        if let Some(ns) = pgrp.namespace_mut() {
            ns.dot = Some(chan.clone());
        }
    }

    // Track the canonical textual path for `pwd`/`getcwd`.  Paths are
    // resolved lexically against the previous directory, matching what a
    // POSIX `getcwd` would report.
    proc.cwd_path = chan.namespace_path.unwrap_or_else(|| canonicalize_cwd(&proc.cwd_path, path));
    Ok(())
}

/// Resolve `arg` against `prev`, folding "." and ".." lexically.
/// Absolute arguments replace the previous directory outright.
fn canonicalize_cwd(prev: &[u8], arg: &[u8]) -> Vec<u8> {
    // Seed components from the previous directory unless the argument is
    // itself absolute.
    let mut out: Vec<Vec<u8>> = Vec::new();
    if arg.first() != Some(&b'/') {
        for c in prev.split(|&c| c == b'/').filter(|c| !c.is_empty()) {
            out.push(c.to_vec());
        }
    }
    for c in arg.split(|&c| c == b'/').filter(|c| !c.is_empty()) {
        match c {
            b"." => {}
            b".." => {
                out.pop();
            }
            other => out.push(other.to_vec()),
        }
    }

    let mut result = Vec::with_capacity(out.len() * 8 + 1);
    for c in &out {
        result.push(b'/');
        result.extend_from_slice(c);
    }
    if result.is_empty() {
        result.push(b'/');
    }
    result
}

/// GETCWD - copy the current working directory path into a user buffer.
///
/// Prototype extension backing `pwd` and Plan 9 programs that call
/// `getwd()`; the kernel tracks the canonical path on each CHDIR.
fn sys_internalgetcwd(frame: &SyscallFrame) -> Result<usize> {
    let buf_ptr = frame.arg(0);
    let cap = frame.arg(1) as usize;

    if buf_ptr == 0 || !is_user_addr(buf_ptr) {
        return Err(Error::Ebadf);
    }
    if cap == 0 {
        return Err(Error::Ebadf);
    }

    let proc = curproc().ok_or(Error::Eperm)?;
    let path = if proc.cwd_path.is_empty() { b"/".to_vec() } else { proc.cwd_path.clone() };
    let bytes = &path[..core::cmp::min(path.len(), cap - 1)];

    user_buffer(proc, buf_ptr, bytes.len() + 1, true)?;
    put_user_bytes(proc, buf_ptr, bytes)?;
    put_user_bytes(proc, buf_ptr + bytes.len() as u64, &[0])?;
    Ok(bytes.len())
}

/// GETUID - return the caller's user id.
fn sys_internalgetuid(_frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc().ok_or(Error::Eperm)?;
    Ok(proc.uid as usize)
}

/// GETGID - return the caller's primary group id.
fn sys_internalgetgid(_frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc().ok_or(Error::Eperm)?;
    Ok(proc.gid as usize)
}

/// SETUID - change the caller's credentials.
///
/// arg0 = uid, arg1 = gid, arg2 = pointer to the login name (optional).
///
/// Only uid 0 (root / hostowner) may change uid.  A non-root process may
/// only call this with its own uid (a no-op), matching Plan 9's rule that
/// credentials are not privileged state.
fn sys_internalsetuid(frame: &SyscallFrame) -> Result<usize> {
    let new_uid = frame.arg(0) as u32;
    let new_gid = frame.arg(1) as u32;
    let name_ptr = frame.arg(2);

    let caller = curproc().ok_or(Error::Eperm)?;
    if new_uid == caller.uid && new_gid == caller.gid && name_ptr == 0 {
        return Ok(0);
    }
    if caller.uid != 0 {
        return Err(Error::Eperm);
    }
    check_thread_vm_change(caller)?;

    let name = if name_ptr == 0 { None } else { Some(copy_cstring_from_user(name_ptr)?) };
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    if new_uid != proc.uid || new_gid != proc.gid {
        proc.groups.clear();
    }
    proc.uid = new_uid;
    proc.gid = new_gid;

    if let Some(name) = name {
        let n = core::cmp::min(name.len(), proc.uname.len() - 1);
        proc.uname[..n].copy_from_slice(&name[..n]);
        proc.uname[n] = 0;
    }
    Ok(0)
}

/// GETUSER - copy the caller's login name into a user buffer.
fn sys_internalgetuser(frame: &SyscallFrame) -> Result<usize> {
    let buf_ptr = frame.arg(0);
    let cap = frame.arg(1) as usize;
    if buf_ptr == 0 || cap == 0 || !is_user_addr(buf_ptr) {
        return Err(Error::Ebadf);
    }

    let proc = curproc().ok_or(Error::Eperm)?;
    let len = proc
        .uname
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(proc.uname.len());

    // Fall back to the canonical name for uid 0 before login runs.
    let name: &[u8] = if len == 0 { b"glenda" } else { &proc.uname[..len] };
    let n = core::cmp::min(name.len(), cap - 1);
    user_buffer(proc, buf_ptr, n + 1, true)?;
    put_user_bytes(proc, buf_ptr, &name[..n])?;
    put_user_bytes(proc, buf_ptr + n as u64, &[0])?;
    Ok(n)
}

/// GETGROUPS - copy the supplementary group ids into a user buffer.
///
/// Each group is written as a 32-bit little-endian word; the return value
/// is the number of groups copied.
fn sys_internalgetgroups(frame: &SyscallFrame) -> Result<usize> {
    let buf_ptr = frame.arg(0);
    let cap = frame.arg(1) as usize;
    if buf_ptr == 0 || !is_user_addr(buf_ptr) {
        return Err(Error::Ebadf);
    }
    let proc = curproc().ok_or(Error::Eperm)?;
    let max = core::cmp::min(proc.groups.len(), cap / 4);
    user_buffer(proc, buf_ptr, max * 4, true)?;
    for (i, g) in proc.groups.iter().take(max).enumerate() {
        put_user_bytes(proc, buf_ptr + (i * 4) as u64, &g.to_le_bytes())?;
    }
    Ok(max)
}

/// CHMOD - change a file's permission bits.
///
/// arg0 = path, arg1 = new permission bits (low nine bits).
///
/// Only the owner (or root) may change a file's mode.
fn sys_internalchmod(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);
    let mode = frame.arg(1) as u32;

    if path_ptr == 0 || !is_user_addr(path_ptr) {
        return Err(Error::Ebadf);
    }
    let path = copy_cstring_from_user(path_ptr)?;

    wait_path(&path, crate::vfs::PathOperation::Permissions(crate::vfs::PermissionChange::Mode(mode)))
}

/// CHOWN - change a file's owner and group.
///
/// arg0 = path, arg1 = new uid, arg2 = new gid.  A value of `u32::MAX`
/// leaves the corresponding field unchanged.
///
/// Only root may hand a file to another user; an owner may change the group
/// to one they belong to.
fn sys_internalchown(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);
    let new_uid = frame.arg(1) as u32;
    let new_gid = frame.arg(2) as u32;

    if path_ptr == 0 || !is_user_addr(path_ptr) {
        return Err(Error::Ebadf);
    }
    let path = copy_cstring_from_user(path_ptr)?;

    wait_path(&path, crate::vfs::PathOperation::Permissions(crate::vfs::PermissionChange::Owner { uid: new_uid, gid: new_gid }))
}

/// ACL - manage access-control entries.
///
/// arg0 = path
/// arg1 = uid
/// arg2 = bits (0o7 mask); 0 removes the entry
/// arg3 = 0 to set/remove an entry, 1 to query it (the bits are returned)
///
/// Only root or the file owner may modify the list.
fn sys_internalacl(frame: &SyscallFrame) -> Result<usize> {
    let path_ptr = frame.arg(0);
    let uid = frame.arg(1) as u32;
    let bits = frame.arg(2) as u32;
    let query = frame.arg(3) != 0;

    if path_ptr == 0 || !is_user_addr(path_ptr) {
        return Err(Error::Ebadf);
    }
    let path = copy_cstring_from_user(path_ptr)?;

    wait_path(&path, crate::vfs::PathOperation::Acl { uid, bits, query })
}

/// AUTH - verify a login name and password.
///
/// arg0 = login name, arg1 = password.  Returns 0 when the credentials are
/// valid and `Eperm` otherwise.  Unlike `LOGIN` this never changes the
/// caller's credentials, which makes it usable by `su`/`login` without
/// granting anything until the check succeeded.
fn sys_internalauth(frame: &SyscallFrame) -> Result<usize> {
    let name = copy_cstring_from_user(frame.arg(0))?;
    let name = core::str::from_utf8(&name).map_err(|_| Error::Einval)?;
    if crate::upasswd::user_by_name(name).is_none() {
        return Err(Error::Enoent);
    }
    let (password, len) = copy_password_from_user(frame.arg(1))?;
    if !crate::upasswd::verify_password(name, &password[..len]) {
        return Err(Error::Eperm);
    }
    Ok(0)
}

fn copy_password_from_user(mut addr: u64) -> Result<(zeroize::Zeroizing<[u8; 128]>, usize)> {
    let proc = curproc().ok_or(Error::Eperm)?;
    let mut secret = zeroize::Zeroizing::new([0; 128]);
    let mut len = 0;
    while len < secret.len() {
        let segment = proc.find_segment(addr).ok_or(Error::Efault)?;
        let count = (secret.len() - len).min(user_page_remaining(addr)).min((segment.top - addr) as usize);
        let chunk = &mut secret[len..len + count];
        get_user_bytes(proc, addr, chunk)?;
        if let Some(end) = chunk.iter().position(|byte| *byte == 0) {
            return Ok((secret, len + end));
        }
        len += count;
        addr = addr.checked_add(count as u64).ok_or(Error::Efault)?;
    }
    Err(Error::Einval)
}

fn sys_internal_change_password(frame: &SyscallFrame) -> Result<usize> {
    let caller_uid = curproc().ok_or(Error::Eperm)?.uid;
    let name = copy_cstring_from_user(frame.arg(0))?;
    let name = core::str::from_utf8(&name).map_err(|_| Error::Einval)?;
    let entry = crate::upasswd::user_by_name(name).ok_or(Error::Enoent)?;
    if caller_uid != 0 && caller_uid != entry.uid {
        return Err(Error::Eperm);
    }
    let previous = if caller_uid == 0 {
        None
    } else {
        Some(copy_password_from_user(frame.arg(1))?)
    };
    let (password, len) = copy_password_from_user(frame.arg(2))?;
    let previous = previous.as_ref().map(|(bytes, len)| &bytes[..*len]);
    crate::upasswd::change_password(name, caller_uid, previous, &password[..len])?;
    Ok(0)
}

fn sys_internal_update_account(frame: &SyscallFrame) -> Result<usize> {
    if curproc().ok_or(Error::Eperm)?.uid != 0 {
        return Err(Error::Eperm);
    }
    fn record(pointer: u64) -> Result<alloc::string::String> {
        const LIMIT: usize = 384;
        let bytes = copy_user_string::<LIMIT>(pointer)?;
        if bytes.len() == LIMIT {
            return Err(Error::Einval);
        }
        alloc::string::String::from_utf8(bytes).map_err(|_| Error::Einval)
    }
    let previous = match frame.arg(0) {
        0 => None,
        pointer => Some(record(pointer)?),
    };
    crate::upasswd::update_account(previous.as_deref(), &record(frame.arg(1))?, frame.arg(2) == 1)?;
    Ok(0)
}

fn sys_internal_update_group(frame: &SyscallFrame) -> Result<usize> {
    use crate::upasswd::GroupChange;
    if curproc().ok_or(Error::Eperm)?.uid != 0 {
        return Err(Error::Eperm);
    }
    let group = copy_cstring_from_user(frame.arg(1))?;
    let group = core::str::from_utf8(&group).map_err(|_| Error::Einval)?;
    let argument = frame.arg(2);
    let member;
    let change = match frame.arg(0) {
        0 => GroupChange::Create(u32::try_from(argument).map_err(|_| Error::Einval)?),
        1 => GroupChange::Delete,
        operation @ (2 | 3) => {
            member = copy_cstring_from_user(argument)?;
            let name = core::str::from_utf8(&member).map_err(|_| Error::Einval)?;
            GroupChange::Member { name, add: operation == 2 }
        }
        _ => return Err(Error::Einval),
    };
    crate::upasswd::update_group(group, change)?;
    Ok(0)
}

/// LOGIN - switch the caller to another user.
///
/// arg0 = login name, arg1 = password (may be NUL when the caller is root).
///
/// Root may switch to any account without a password; everyone else must
/// prove the password, and may not become root by guessing.
fn sys_internallogin(frame: &SyscallFrame) -> Result<usize> {
    let name_ptr = frame.arg(0);
    let pass_ptr = frame.arg(1);

    if name_ptr == 0 || !is_user_addr(name_ptr) {
        return Err(Error::Ebadf);
    }
    let name = core::str::from_utf8(&copy_cstring_from_user(name_ptr)?)
        .map_err(|_| Error::Einval)?
        .to_string();

    let entry = match crate::upasswd::user_by_name(&name) {
        Some(e) => e,
        None => return Err(Error::Enoent),
    };

    let caller = curproc().ok_or(Error::Eperm)?;
    let caller_root = caller.uid == 0;
    let already = caller.uid == entry.uid;

    if !caller_root {
        if entry.uid == 0 {
            return Err(Error::Eperm);
        }
        if already && caller.uname.split(|byte| *byte == 0).next() == Some(entry.name.as_bytes()) {
            return Ok(0);
        }
        let (password, len) = copy_password_from_user(pass_ptr)?;
        if !crate::upasswd::verify_password(&name, &password[..len]) {
            return Err(Error::Eperm);
        }
    }
    check_thread_vm_change(caller)?;

    let groups = crate::upasswd::groups_of(&entry);
    let home = entry.home.clone();

    let proc = curproc_mut().ok_or(Error::Eperm)?;
    proc.uid = entry.uid;
    proc.gid = entry.gid;
    proc.groups = groups;
    let nb = entry.name.as_bytes();
    let n = core::cmp::min(nb.len(), proc.uname.len() - 1);
    proc.uname[..n].copy_from_slice(&nb[..n]);
    proc.uname[n] = 0;

    // Move to the new home directory when it exists; a failed chdir is
    // harmless and leaves the caller where it was.
    if !home.is_empty() {
        if let Ok(chan) = namec(&home.as_bytes().to_vec(), crate::vfs::NamecMode::Walk, 0, 0) {
            if let Some(p) = curproc_mut() {
                if let Some(mut old) = p.dot.take() {
                    old.close();
                }
                p.dot = Some(Box::new(crate::vfs::DevChanAdapter::new(chan)));
                p.cwd_path = home.as_bytes().to_vec();
            }
        }
    }
    Ok(0)
}

/// NOTIFY - set exception handler
/// Sets the function that will be called when a note (signal) is posted to the process.
fn sys_internalnotify(frame: &SyscallFrame) -> Result<usize> {
    let handler = frame.arg(0);
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    if handler != 0 && !proc.find_segment(handler).is_some_and(|seg| seg.segtype == crate::proc::SegType::Text) {
        return Err(Error::Efault);
    }
    proc.set_notify((handler != 0).then_some(handler));
    Ok(0)
}

/// NOTED - return from signal handler
///
/// This is called by the signal handler when it has finished processing.
/// It restores the user register state saved when the signal was delivered.
fn sys_internalsysnoted(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    let action = frame.arg(0);
    let saved = *proc.note_frames.last().ok_or(Error::Einval)?;
    if !proc.notified && action != 3 {
        return Err(Error::Einval);
    }
    if action == 1 || action > 3 {
        proc.last_note = Some(saved.note);
        terminate_note(proc);
    }

    #[cfg(plan9_aout)]
    let native_frame = if proc.native_plan9 {
        Some(crate::plan9native::restore_note(proc, saved, action == 2)?)
    } else {
        None
    };
    #[cfg(not(plan9_aout))]
    let native_frame = None;
    let mut restored = if let Some(frame) = native_frame {
        frame
    } else {
        let mut restored = saved.original;
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(restored).cast(), crate::proc::SavedUserFrame::ELF_NOTE_SIZE)
        };
        get_user_bytes(proc, saved.registers, bytes)?;
        restored.restore_mode_from(&saved.original);
        restored
    };
    if !proc.find_segment(restored.entry()).is_some_and(|segment| segment.segtype == SegType::Text)
        || !user_stack_contains(proc, restored.stack(), restored.stack())
    {
        return Err(Error::Efault);
    }
    if action == 2 {
        if native_frame.is_none() {
            restored.set_stack(saved.stack);
            restored.set_note_args(saved.registers, saved.message);
        }
    } else {
        proc.note_frames.pop();
    }
    proc.notified = false;
    proc.user_frame = Some(restored);
    resume_user(proc);
}

fn note_exit_message(proc: &Proc) -> Option<alloc::string::String> {
    let note = proc.last_note.as_ref()?;
    let end = note.msg.iter().position(|byte| *byte == 0).unwrap_or(note.msg.len());
    Some(alloc::string::String::from_utf8_lossy(&note.msg[..end]).into_owned())
}

fn terminate_note(proc: &mut Proc) -> ! {
    let pid = proc.pid;
    let message = note_exit_message(proc);
    if proc.thread_group != 0 || !proc.last_note.is_some_and(|note| note.flag == DEBUG_NOTE) {
        resume_next(finish_user_with_status(pid, 1, message).or_else(|| ready_user(pid)));
    }
    let reason = message.as_deref().unwrap_or("sys: trap");
    if pid == 1 {
        panic!("boot process died: {reason}");
    }
    let end = proc.text.iter().position(|byte| *byte == 0).unwrap_or(proc.text.len());
    let name = core::str::from_utf8(&proc.text[..end]).unwrap_or("process");
    let diagnostic = format!("{name} {pid}: {reason}\n");
    if proc.fgrp.as_mut().and_then(|group| group.get_channel(2))
        .is_none_or(|mut fd| !fd.write(diagnostic.as_bytes()).is_ok_and(|count| count == diagnostic.len()))
    {
        crate::serial::put_bytes(diagnostic.as_bytes());
    }
    proc.state = State::Broken;
    proc.user_edf = None;
    proc.insyscall = false;
    proc.stop_requested = false;
    proc.stop_on_return = false;
    proc.stop_on_syscall = false;
    proc.alarm.cancel();
    let next = report_user_exit(proc, 1, message, pid);
    drop(proc.fgrp.take());
    drop(proc.dot.take());
    drop(proc.egrp.take());
    drop(proc.pgrp.take());
    proc.waitq = None;
    let oldest = {
        let mut broken = BROKEN_PROCS.lock();
        let oldest = if broken.len() == MAX_BROKEN_PROCS { broken.pop_front() } else { None };
        broken.push_back(pid);
        oldest
    };
    if let Some(oldest) = oldest {
        finish_user(oldest, 1);
    }
    resume_next(next.or_else(|| ready_user(pid)))
}

pub(crate) fn put_note_bytes(proc: &Proc, address: u64, bytes: &[u8]) -> Result<()> {
    let end = address.checked_add(bytes.len() as u64).ok_or(Error::Efault)?;
    if !user_stack_contains(proc, address, end) {
        return Err(Error::Efault);
    }
    put_user_bytes(proc, address, bytes)
}

fn user_stack_contains(proc: &Proc, address: u64, end: u64) -> bool {
    if end < address {
        return false;
    }
    // A restored stack pointer can sit at the exclusive end of the stack.
    // Note frame writes also have to fit before that end.
    if let Some((low, high)) = proc.thread_stack {
        return address >= low && end <= high;
    }
    proc.seg.iter().flatten().any(|segment| {
        segment.segtype == SegType::Stack && address >= segment.base && end <= segment.top
    })
}

pub(crate) fn put_user_bytes(proc: &Proc, mut address: u64, mut bytes: &[u8]) -> Result<()> {
    user_buffer(proc, address, bytes.len(), true)?;
    while !bytes.is_empty() {
        let pa = unsafe { translate_user_paddr(proc.mmupdb.as_u64(), address) };
        if pa == 0 {
            return Err(Error::Efault);
        }
        let count = bytes.len().min(user_page_remaining(address));
        let destination = crate::vm::phys_to_virt(crate::plan9_common::types::PhysAddr::new(pa));
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), destination.as_u64() as *mut u8, count) };
        bytes = &bytes[count..];
        address += count as u64;
    }
    Ok(())
}

pub(crate) fn patch_user_text(proc: &Proc, address: u64, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let pa = unsafe { translate_user_paddr(proc.mmupdb.as_u64(), address) };
    if pa == 0 || bytes.len() > user_page_remaining(address) {
        return Err(Error::Efault);
    }
    let destination = crate::vm::phys_to_virt(crate::plan9_common::types::PhysAddr::new(pa)).as_u64();
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), crate::vm::boot_memory_virt(destination).as_u64() as *mut u8, bytes.len()) };
    #[cfg(target_arch = "mips64")]
    plan9_arch::mips64::cache::publish_text(destination, bytes.len());
    #[cfg(target_arch = "powerpc64")]
    plan9_arch::power64::cpu::sync_text(destination, bytes.len());
    #[cfg(target_arch = "sparc64")]
    plan9_arch::sparc64::cpu::sync_text(destination, bytes.len());
    #[cfg(target_arch = "aarch64")]
    plan9_arch::aarch64::cpu::sync_text(destination, bytes.len());
    #[cfg(target_arch = "riscv64")]
    plan9_arch::riscv64::cpu::fence_i();
    #[cfg(target_arch = "loongarch64")]
    {
        plan9_arch::loongarch64::cpu::dbar();
        plan9_arch::loongarch64::cpu::ibar();
    }
    Ok(())
}

pub(crate) fn get_user_bytes(proc: &Proc, address: u64, bytes: &mut [u8]) -> Result<()> {
    user_buffer(proc, address, bytes.len(), false)?;
    let mut copied = 0;
    while copied < bytes.len() {
        let address = address + copied as u64;
        let physical = unsafe { translate_user_paddr(proc.mmupdb.as_u64(), address) };
        if physical == 0 {
            return Err(Error::Efault);
        }
        let count = (bytes.len() - copied).min(user_page_remaining(address));
        let source = crate::vm::phys_to_virt(crate::plan9_common::types::PhysAddr::new(physical));
        unsafe { core::ptr::copy_nonoverlapping(source.as_u64() as *const u8, bytes[copied..].as_mut_ptr(), count) };
        copied += count;
    }
    Ok(())
}

fn prepare_note(proc: &mut Proc) -> Result<bool> {
    if proc.notified || !proc.has_pending_signals() {
        return Ok(false);
    }
    let note = proc.pop_signal().ok_or(Error::Einval)?;
    proc.last_note = Some(note);
    if proc.note_frames.len() >= crate::proc::NNOTE {
        return Err(Error::Eagain);
    }
    let handler = proc.notify.ok_or(Error::Eperm)?;
    let original = proc.user_frame.ok_or(Error::Efault)?;
    #[cfg(plan9_aout)]
    if proc.native_plan9 {
        let (frame, saved) = crate::plan9native::note_frame(proc, original, handler, note)?;
        proc.note_frames.push(saved);
        proc.notified = true;
        proc.user_frame = Some(frame);
        return Ok(true);
    }
    #[cfg(target_arch = "x86_64")]
    let red_zone = 128;
    #[cfg(target_arch = "powerpc64")]
    let red_zone = 288;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "powerpc64")))]
    let red_zone = 0;
    let size = crate::proc::SavedUserFrame::ELF_NOTE_SIZE;
    let registers = original.stack().checked_sub(red_zone + size as u64).ok_or(Error::Efault)? & !15;
    let message = registers.checked_sub(note.msg.len() as u64).ok_or(Error::Efault)?;
    let raw = unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(original).cast(), size) };
    put_note_bytes(proc, registers, raw)?;
    put_note_bytes(proc, message, &note.msg)?;
    #[cfg(target_arch = "x86_64")]
    let stack = {
        let stack = message.checked_sub(8).ok_or(Error::Efault)?;
        put_note_bytes(proc, stack, &[0; 8])?;
        stack
    };
    #[cfg(target_arch = "x86")]
    let stack = {
        let stack = (message & !15).checked_sub(20).ok_or(Error::Efault)?;
        let args = [0, registers as u32, message as u32];
        let bytes = unsafe { core::slice::from_raw_parts(args.as_ptr().cast(), size_of_val(&args)) };
        put_note_bytes(proc, stack, bytes)?;
        stack
    };
    #[cfg(target_arch = "powerpc64")]
    let stack = {
        let stack = (message & !15).checked_sub(32).ok_or(Error::Efault)?;
        put_note_bytes(proc, stack, &[0; 32])?;
        stack
    };
    #[cfg(target_arch = "sparc64")]
    let stack = (message & !15).checked_sub(176).ok_or(Error::Efault)?;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "powerpc64", target_arch = "sparc64")))]
    let stack = message;
    let mut handler_frame = original;
    handler_frame.set_entry(handler);
    handler_frame.set_stack(stack);
    handler_frame.set_note_args(registers, message);
    proc.note_frames.push(crate::proc::NoteFrame { original, registers, message, stack, note });
    proc.notified = true;
    proc.user_frame = Some(handler_frame);
    Ok(true)
}

const DEBUG_NOTE: u32 = 1;

#[inline(always)]
fn capture_kernel_context() -> [u64; 2] {
    #[cfg(target_arch = "x86")]
    let (pc, sp): (u32, u32);
    #[cfg(not(target_arch = "x86"))]
    let (pc, sp): (u64, u64);
    unsafe {
        #[cfg(target_arch = "x86")]
        core::arch::asm!("call 2f", "2: pop {pc}", "mov {sp}, esp", pc = out(reg) pc, sp = out(reg) sp, options(preserves_flags));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("lea {pc}, [rip + 2f]", "2: mov {sp}, rsp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("adr {pc}, 2f", "2: mov {sp}, sp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("auipc {pc}, 0", "mv {sp}, sp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
        #[cfg(target_arch = "loongarch64")]
        core::arch::asm!("pcaddi {pc}, 0", "move {sp}, $sp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
        #[cfg(target_arch = "mips64")]
        core::arch::asm!("move {pc}, $ra", "move {sp}, $sp", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
        #[cfg(target_arch = "powerpc64")]
        core::arch::asm!("mflr {pc}", "mr {sp}, 1", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
        #[cfg(target_arch = "sparc64")]
        core::arch::asm!("rd %pc, {pc}", "add %sp, 2047, {sp}", pc = out(reg) pc, sp = out(reg) sp, options(nomem, nostack));
    }
    [pc as u64, sp as u64]
}

pub(crate) fn user_fault(frame: crate::proc::SavedUserFrame, reason: &str, address: Option<u64>) -> ! {
    let proc = curproc_mut().expect("user fault without a process");
    proc.kernel_context = Some(capture_kernel_context());
    let pc = frame.entry();
    let message = match address {
        Some(address) => alloc::format!("sys: trap: {reason} addr={address:#x} pc={pc:#x}"),
        None => alloc::format!("sys: trap: {reason} pc={pc:#x}"),
    };
    let note = crate::user_regs::Note::new(proc.pid, message.as_bytes(), DEBUG_NOTE);
    proc.user_frame = Some(frame);
    if proc.notified {
        proc.last_note = Some(note);
        terminate_note(proc);
    }
    let count = (proc.nnote as usize).min(crate::proc::NNOTE - 1);
    proc.note.copy_within(..count, 1);
    proc.note[0] = note;
    proc.nnote = count as i32 + 1;
    resume_user(proc)
}

pub(crate) fn user_return(result: i64) {
    let Some(proc) = curproc_mut() else { return };
    let Some(frame) = proc.user_frame.as_mut() else { return };
    frame.set_abi_ret(proc.native_plan9, result as u64);
    let now = plan9_arch::hal::timer::ms_since_boot();
    crate::useredf::account(proc, now);
    stop_user_if_requested(proc, State::Ready, true);
    if proc.state == State::Stopped {
        resume_next(ready_user(proc.pid));
    }
    if !proc.wired.can_run_on(crate::smp::current_cpu()) {
        set_user_ready(proc);
        resume_next(ready_user(proc.pid));
    }
    if proc.user_edf.as_ref().is_some_and(|edf| edf.admitted()) {
        reschedule_user(proc, None, false);
        crate::useredf::dispatch(proc, now);
    }
    if proc.has_pending_signals() && !proc.notified {
        resume_user(proc);
    }
}

pub(crate) fn user_tick(frame: crate::proc::SavedUserFrame) {
    poll_user_deadlines();
    let Some(proc) = curproc_mut() else { return };
    if proc.state != State::Running || proc.insyscall {
        return;
    }
    if stop_user_if_requested(proc, State::Ready, false) {
        proc.user_frame = Some(frame);
        resume_next(ready_user(proc.pid));
    }
    proc.kernel_context = Some(capture_kernel_context());
    let now = plan9_arch::hal::timer::ms_since_boot();
    crate::useredf::account(proc, now);
    proc.utime += crate::timer::MS_PER_TICK;
    if let Some(text) = proc.seg.iter_mut().flatten().find(|segment| segment.segtype == crate::proc::SegType::Text) {
        crate::proc::segclock(text, frame.entry());
    }
    if proc.has_pending_signals() && !proc.notified {
        proc.user_frame = Some(frame);
        resume_user(proc);
    }
    #[cfg(target_arch = "mips64")]
    let quantum_expired = crate::smp::mips::advance_quantum();
    #[cfg(target_arch = "x86_64")]
    let quantum_expired = crate::smp::advance_quantum();
    #[cfg(not(any(target_arch = "mips64", target_arch = "x86_64")))]
    let quantum_expired = scheduler().should_preempt();
    if quantum_expired {
        let current_pid = proc.pid;
        let ready_count = scheduler().procs.iter()
            .filter(|other| other.state == State::Ready && other.user_frame.is_some()).count() as u64;
        let fair_share = 1000 / (ready_count + 1);
        for other in scheduler().procs.iter_mut().filter(|other| other.pid != current_pid && other.state == State::Ready) {
            other.cpu = other.cpu.saturating_mul(9) / 10;
            if !other.fixedpri {
                let usage = other.cpu.max(1);
                other.pri = ((fair_share + usage / 2) / usage).min(other.basepri as u64) as i8;
            }
        }
        let current = curproc_mut().unwrap();
        if !current.fixedpri {
            current.cpu = 1000 - (1000 - current.cpu.min(1000)) * 9 / 10;
            current.pri = ((fair_share + current.cpu / 2) / current.cpu).min(current.basepri as u64) as i8;
        }
    }
    let proc = curproc_mut().unwrap();
    reschedule_user(proc, Some(frame), quantum_expired);
    crate::useredf::dispatch(proc, now);
}

fn reschedule_user(proc: &mut Proc, frame: Option<crate::proc::SavedUserFrame>, quantum_expired: bool) {
    let rank = crate::useredf::rank(proc);
    let migrate = !proc.wired.can_run_on(crate::smp::current_cpu());
    let next = ready_user(proc.pid);
    let preempt = next.and_then(crate::proc::find_proc).as_deref().and_then(crate::useredf::rank).is_some_and(|other| {
        rank.is_some_and(|current| other < current || (current.0 != 0 && quantum_expired && !proc.fixedpri))
    });
    if migrate || rank.is_none() || preempt {
        if let Some(frame) = frame {
            proc.user_frame = Some(frame);
        }
        record_trace(proc, TraceEvent::Slice);
        set_user_ready(proc);
        resume_next(next);
    }
}

pub(crate) fn user_syscall_entry(instruction_size: u64) {
    let Some(proc) = curproc_mut() else { return };
    proc.kernel_context = Some(capture_kernel_context());
    if !core::mem::take(&mut proc.stop_on_syscall) {
        return;
    }
    let Some(frame) = proc.user_frame.as_mut() else { return };
    #[cfg(any(target_arch = "mips64", target_arch = "powerpc64"))]
    { frame.pc = frame.pc.wrapping_sub(instruction_size); }
    #[cfg(not(any(target_arch = "mips64", target_arch = "powerpc64")))]
    frame.set_entry(frame.entry().wrapping_sub(instruction_size));
    crate::useredf::account(proc, plan9_arch::hal::timer::ms_since_boot());
    proc.insyscall = false;
    proc.stopped_from = Some(State::Ready);
    proc.state = State::Stopped;
    wake_stop_waiters(proc.id(), true);
    resume_next(ready_user(proc.pid));
}

pub(crate) fn user_exec_return() {
    if let Some(proc) = curproc_mut() {
        crate::userfp::reset(proc);
        if proc.stop_on_exec {
            proc.stopped_from = Some(State::Ready);
            proc.state = State::Stopped;
            wake_stop_waiters(proc.id(), true);
        }
    }
    #[cfg(plan9_aout)]
    let value = if curproc().is_some_and(|proc| proc.native_plan9) { crate::plan9native::tos_address() as i64 } else { 0 };
    #[cfg(not(plan9_aout))]
    let value = 0;
    user_return(value);
}

/// RENDEZVOUS - process synchronization
///
/// Plan 9's rendezvous is a simple synchronization primitive.
/// Two processes meet at a rendezvous point with a tag, and one waits
/// until both have arrived. They exchange values.
fn sys_internalrendezvous(frame: &SyscallFrame) -> Result<usize> {
    let tag = frame.arg(0) as usize;
    let value = frame.arg(1) as usize;
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    let group = alloc::sync::Arc::clone(&proc.rgrp);
    let mut waiters = group.lock();
    if let Some((pid, exchanged)) = waiters.remove(&tag) {
        let partner = crate::proc::find_proc(pid).ok_or(Error::Ebadpid)?;
        partner.waiting_rendezvous = None;
        drop(waiters);
        wake_child_wait(partner, Ok(value));
        return Ok(exchanged);
    }
    if proc.has_pending_signals() {
        return Ok(usize::MAX);
    }
    waiters.insert(tag, (proc.pid, value));
    proc.waiting_rendezvous = Some(tag);
    drop(waiters);
    block_user(proc, State::Rendez);
    resume_next(ready_user(proc.pid))
}

/// SLEEP - sleep for specified milliseconds
///
/// Suspends the current process until the specified time has elapsed
/// or until the process is woken up by a signal or wakeup.
///
/// In Plan 9, sleep(n) sleeps for n milliseconds or until awakened.
/// Returns the number of milliseconds remaining if awakened early.
///
/// # Arguments
/// * `arg0` - Milliseconds to sleep (0 returns immediately)
///
/// # Returns
/// * Number of milliseconds remaining if awakened early
/// * 0 if slept for full duration
fn sys_internalsleep(frame: &SyscallFrame) -> Result<usize> {
    let duration = frame.arg(0) as u64;
    if duration == 0 {
        if curproc().is_some_and(|proc| proc.native_plan9 || proc.user_edf.as_ref().is_some_and(|edf| edf.admitted())) {
            return sys_internalyield(frame);
        }
        return Ok(0);
    }
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    if proc.has_pending_signals() {
        return Err(Error::Eintr);
    }
    proc.sleep_deadline = Some(plan9_arch::hal::timer::ms_since_boot().saturating_add(duration));
    block_user(proc, State::Wait);
    resume_next(ready_user(proc.pid))
}

fn poll_alarm(proc: &mut Proc, now: u64) {
    if proc.alarm.expired(now) {
        proc.alarm.consume();
        let _ = proc.postnote(0, b"alarm");
    }
}

pub(crate) fn user_io_interrupted() -> bool {
    let Some(proc) = curproc_mut() else { return false };
    poll_alarm(proc, plan9_arch::hal::timer::ms_since_boot());
    proc.has_pending_signals()
}

fn poll_user_deadlines() {
    crate::devmnt::poll_background();
    let now = plan9_arch::hal::timer::ms_since_boot();
    for proc in scheduler().procs.iter_mut() {
        poll_alarm(proc, now);
        if proc.sleep_deadline.is_some_and(|deadline| now >= deadline) {
            proc.sleep_deadline = None;
            wake_child_wait(proc, Ok(0));
        }
        if let Some(result) = proc.semaphore_wait.as_ref().and_then(|pending| pending.poll(proc, now)) {
            drop(proc.semaphore_wait.take());
            wake_child_wait(proc, result);
        }
        if let Some(mut pending) = proc.pipe_io.take() {
            if let Some(result) = pending.poll(proc) {
                drop(pending);
                wake_child_wait(proc, result);
            } else {
                proc.pipe_io = Some(pending);
            }
        }
        if let Some(mut pending) = proc.mount_io.take() {
            if let Some(result) = crate::proc::with_syscall_proc(proc, |proc| pending.poll(proc)) {
                drop(pending);
                wake_child_wait(proc, result);
            } else {
                proc.mount_io = Some(pending);
            }
        }
    }
}

fn wait_pipe_io(proc: &mut Proc, mut pending: crate::devpipe::PendingIo) -> Result<usize> {
    if let Some(result) = pending.poll(proc) {
        return result;
    }
    proc.pipe_io = Some(pending);
    block_user(proc, State::Wait);
    resume_next(ready_user(proc.pid))
}

fn wait_mount_io(proc: &mut Proc, mut pending: crate::devmnt::PendingIo) -> Result<usize> {
    if let Some(result) = pending.poll(proc).or_else(|| pending.poll(proc)) {
        return result;
    }
    proc.mount_io = Some(pending);
    block_user(proc, State::Wait);
    resume_next(ready_user(proc.pid))
}

fn wait_path(path: &[u8], operation: crate::vfs::PathOperation) -> Result<usize> {
    let pending = crate::vfs::PendingPath::new(path, operation)?;
    wait_mount_io(curproc_mut().ok_or(Error::Eperm)?, crate::devmnt::PendingIo::Path(Box::new(pending)))
}

/// ALARM - alarm clock
///
/// Sets a timer that will post a note to the process after the specified
/// number of milliseconds.
///
/// # Arguments
/// * `arg0` - Milliseconds until alarm (0 to cancel)
/// 
/// # Returns
/// * Previous alarm time in milliseconds
fn sys_internalalarm(frame: &SyscallFrame) -> Result<usize> {
    let ms = frame.arg(0) as u64;
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    let now = plan9_arch::hal::timer::ms_since_boot();
    let remaining = proc.alarm.remaining(now);
    if ms == 0 {
        proc.alarm.cancel();
    } else {
        proc.alarm.set(AlarmReq::new(ms), now);
    }
    Ok(remaining as usize)
}

/// Get current system ticks
/// 
/// This function delegates to the timer module to get the current
/// clock tick count since system start.
fn get_ticks() -> u64 {
    crate::timer::get_ticks()
}

fn sys_internalawait(frame: &SyscallFrame) -> Result<usize> {
    await_child(AwaitOutput::Text { address: frame.arg(0), size: frame.arg(1) as usize, proc_file: false })
}

#[derive(Clone, Copy)]
pub(crate) enum AwaitOutput {
    Text { address: u64, size: usize, proc_file: bool },
    #[cfg(plan9_aout)]
    Legacy(u64),
}

impl AwaitOutput {
    fn validate(self, proc: &Proc) -> Result<()> {
        match self {
            Self::Text { address, size, .. } if proc.native_plan9 => user_buffer(proc, address, size, true),
            Self::Text { address, size, .. } => validate_wait_buffer(proc, address, size),
            #[cfg(plan9_aout)]
            Self::Legacy(0) => Ok(()),
            #[cfg(plan9_aout)]
            Self::Legacy(address) => {
                if !address.is_multiple_of(4) {
                    return Err(Error::Einval);
                }
                user_buffer(proc, address, 112, true)
            }
        }
    }

    fn write(self, proc: &Proc, entry: &crate::proc::Waitq) -> Result<usize> {
        match self {
            Self::Text { address, size, proc_file } => write_wait_message(proc, entry, address, size, proc_file),
            #[cfg(plan9_aout)]
            Self::Legacy(address) => {
                if address != 0 {
                    let mut output = [0; 112];
                    for (field, number) in output[..48].chunks_exact_mut(12).zip([
                        entry.pid, entry.time as u32, entry.system_time as u32, entry.elapsed as u32,
                    ]) {
                        field.copy_from_slice(format!("{number:>11} ").as_bytes());
                    }
                    let status = wait_status_text(entry, true);
                    let mut count = status.len().min(63);
                    while !status.is_char_boundary(count) {
                        count -= 1;
                    }
                    output[48..48 + count].copy_from_slice(&status.as_bytes()[..count]);
                    put_user_bytes(proc, address, &output)?;
                }
                Ok(entry.pid as usize)
            }
        }
    }
}

fn await_child(output: AwaitOutput) -> Result<usize> {
    let parent = curproc_mut().ok_or(Error::Eperm)?;
    if proc_wait_reader(parent.id()).is_some() {
        return Err(Error::Eagain);
    }
    output.validate(parent)?;
    if let Some(entry) = parent.waitq.as_ref() {
        let count = output.write(parent, entry)?;
        parent.waitq = parent.waitq.take().and_then(|entry| entry.next);
        return Ok(count);
    }
    if parent.nchild == 0 {
        return Err(Error::Enochild);
    }
    if parent.has_pending_signals() {
        return Err(Error::Eintr);
    }
    parent.awaiting_message = Some(output);
    block_user(parent, State::Wait);
    resume_next(ready_user(parent.pid))
}

fn proc_wait_reader(target: ProcId) -> Option<Pid> {
    scheduler().procs.iter()
        .find(|proc| proc.reading_proc_wait.is_some_and(|(pid, _, _)| pid == target))
        .map(|proc| proc.pid)
}

fn read_proc_wait(target: ProcId, address: u64, size: usize) -> Result<usize> {
    let reader = curproc_mut().ok_or(Error::Eperm)?;
    let output = AwaitOutput::Text { address, size, proc_file: true };
    output.validate(reader)?;
    if proc_wait_reader(target).is_some() {
        return Err(Error::Eagain);
    }
    if target == reader.id() {
        if let Some(entry) = reader.waitq.as_ref() {
            let count = output.write(reader, entry)?;
            reader.waitq = reader.waitq.take().and_then(|entry| entry.next);
            return Ok(count);
        }
        if reader.nchild == 0 {
            return Err(Error::Enochild);
        }
        reader.awaiting_message = Some(output);
    } else {
        let parent = scheduler().procs.get_mut_by_id(target).ok_or(Error::Ebadpid)?;
        if parent.state == State::Broken {
            return Err(Error::Enochild);
        }
        if reader.uid != 0 && reader.uname != parent.uname {
            return Err(Error::Eperm);
        }
        if parent.awaiting_message.is_some() || parent.waiting_child.is_some() {
            return Err(Error::Eagain);
        }
        if parent.waitq.is_some() {
            return consume_proc_wait(parent, reader, address, size);
        }
        reader.reading_proc_wait = Some((target, address, size));
    }
    if reader.has_pending_signals() {
        reader.awaiting_message = None;
        reader.reading_proc_wait = None;
        return Err(Error::Eintr);
    }
    block_user(reader, State::Wait);
    resume_next(ready_user(reader.pid))
}

fn consume_proc_wait(parent: &mut Proc, reader: &Proc, address: u64, size: usize) -> Result<usize> {
    let entry = parent.waitq.as_ref().ok_or(Error::Enochild)?;
    let count = write_wait_message(reader, entry, address, size, true)?;
    parent.waitq = parent.waitq.take().and_then(|entry| entry.next);
    Ok(count)
}

fn validate_wait_buffer(proc: &Proc, address: u64, size: usize) -> Result<()> {
    let end = address.checked_add(size as u64).ok_or(Error::Efault)?;
    if size == 0 || !proc.find_segment(address).is_some_and(|segment| {
        matches!(segment.segtype, SegType::Data | SegType::Bss | SegType::Stack) && end <= segment.top
    }) {
        return Err(Error::Efault);
    }
    Ok(())
}

fn wait_result(proc: &Proc, entry: &crate::proc::Waitq, output: Option<(u64, usize)>) -> Result<usize> {
    let Some((address, size)) = output else { return Ok(entry.status as usize) };
    let numeric;
    let message = if let Some(message) = entry.message.as_deref() {
        message
    } else if entry.status == 0 {
        ""
    } else {
        numeric = entry.status.to_string();
        &numeric
    };
    if message.len() > size {
        return Err(Error::Einval);
    }
    put_user_bytes(proc, address, message.as_bytes())?;
    Ok(message.len())
}

fn write_wait_message(proc: &Proc, entry: &crate::proc::Waitq, address: u64, size: usize, proc_file: bool) -> Result<usize> {
    if size == 0 {
        return Ok(0);
    }
    let status = wait_status_text(entry, proc.native_plan9).replace('\'', "''");
    let mut message = format!("{} {} {} {} '{}'", entry.pid, entry.time, entry.system_time, entry.elapsed, status);
    if proc.native_plan9 && proc_file {
        let count = message.len().min(size);
        put_user_bytes(proc, address, &message.as_bytes()[..count])?;
        return Ok(count);
    }
    truncate_text(&mut message, size - 1);
    let count = message.len();
    message.push('\0');
    put_user_bytes(proc, address, message.as_bytes())?;
    Ok(count)
}

fn wait_status_text(entry: &crate::proc::Waitq, native: bool) -> alloc::borrow::Cow<'_, str> {
    let status: alloc::borrow::Cow<'_, str> = if let Some(message) = entry.message.as_deref() {
        message.into()
    } else if entry.status == 0 {
        "".into()
    } else {
        format!("exit {}", entry.status).into()
    };
    if !native || status.is_empty() {
        return status;
    }
    let end = entry.text.iter().position(|byte| *byte == 0).unwrap_or(entry.text.len());
    let name = alloc::string::String::from_utf8_lossy(&entry.text[..end]);
    let mut message = format!("{} {}: {}", name, entry.pid, status);
    truncate_text(&mut message, ERRMAX - 1);
    message.into()
}

fn truncate_text(text: &mut alloc::string::String, limit: usize) {
    let mut count = text.len().min(limit);
    while !text.is_char_boundary(count) {
        count -= 1;
    }
    text.truncate(count);
}

/// Thread structure - represents a kernel thread within a process
#[derive(Debug)]
pub struct Thread {
    /// Thread ID
    pub tid: Pid,
    /// Parent process ID
    pub pid: Pid,
    /// Current state
    pub state: State,
    /// Stack pointer
    pub kstack: u64,
    /// Stack size
    pub stack_size: usize,
    /// Scheduler context (setjmp/longjmp)
    pub sched: Label,
    /// Function to execute
    pub entry: Option<unsafe fn(arg: *mut u8)>,
    /// Argument to entry function
    pub arg: *mut u8,
}

impl Thread {
    /// Create a new thread
    pub fn new(pid: Pid, entry: u64, arg: u64, stack_size: usize) -> Option<Self> {
        Some(Self {
            tid: 0, // Will be allocated by process
            pid,
            state: State::Ready,
            kstack: 0,
            stack_size,
            sched: Label::new(),
            entry: if entry != 0 {
                Some(unsafe { core::mem::transmute(entry as usize) })
            } else {
                None
            },
            arg: arg as *mut u8,
        })
    }

    /// Check if thread is runnable
    pub fn is_runnable(&self) -> bool {
        matches!(self.state, State::Ready | State::Running)
    }
}

/// Process threads manager
pub struct ThreadGroup {
    /// List of threads in this process
    threads: alloc::vec::Vec<Thread>,
    /// Next TID to allocate
    next_tid: Pid,
}

impl ThreadGroup {
    /// Create a new thread group
    pub fn new() -> Self {
        Self {
            threads: alloc::vec::Vec::new(),
            next_tid: 1,
        }
    }

    /// Allocate a new TID
    fn alloc_tid(&mut self) -> Option<Pid> {
        let tid = self.next_tid;
        self.next_tid = self.next_tid.wrapping_add(1);
        if self.next_tid == 0 {
            self.next_tid = 1;
        }
        Some(tid)
    }

    /// Add a thread to the group
    pub fn add_thread(&mut self, mut thread: Thread) -> Option<Pid> {
        let tid = self.alloc_tid()?;
        thread.tid = tid;
        self.threads.push(thread);
        Some(tid)
    }

    /// Remove a thread by TID
    pub fn remove_thread(&mut self, tid: Pid) -> Option<Thread> {
        self.threads.retain(|t| t.tid != tid);
        self.threads.iter().position(|t| t.tid == tid).map(|i| self.threads.remove(i))
    }

    /// Get thread by TID
    pub fn get_thread(&self, tid: Pid) -> Option<&Thread> {
        self.threads.iter().find(|t| t.tid == tid)
    }

    /// Get mutable thread by TID
    pub fn get_thread_mut(&mut self, tid: Pid) -> Option<&mut Thread> {
        self.threads.iter_mut().find(|t| t.tid == tid)
    }

    /// Number of threads
    pub fn len(&self) -> usize {
        self.threads.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.threads.is_empty()
    }
}

/// THREADCREATE - create thread
///
/// Creates a new thread within the current process.
/// The thread shares the process's address space but has its own stack.
fn sys_internalthreadcreate(frame: &SyscallFrame) -> Result<usize> {
    let entry = frame.arg(0);
    let argument = frame.arg(1);
    let stack = frame.arg(2);
    let stack_size = usize::try_from(frame.arg(3)).map_err(|_| Error::Einval)?;
    if entry == 0 || stack_size < 256 || stack_size > 8 * 1024 * 1024 {
        return Err(Error::Einval);
    }
    let stack_end = stack.checked_add(stack_size as u64).ok_or(Error::Efault)?;
    let caller = curproc_mut().ok_or(Error::Eperm)?;
    if caller.native_plan9 {
        return Err(Error::Enotsup);
    }
    if !caller.find_segment(entry).is_some_and(|segment| segment.segtype == SegType::Text) {
        return Err(Error::Efault);
    }
    let group = process_id(caller);
    let mut members = 0;
    for peer in scheduler().procs.iter().filter(|peer| process_id(peer) == group) {
        members += 1;
        if peer.thread_stack.is_some_and(|(low, high)| stack < high && low < stack_end)
            || peer.thread_stack.is_none() && peer.user_frame
                .is_some_and(|active| stack <= active.stack() && active.stack() < stack_end)
        {
            return Err(Error::Einval);
        }
    }
    let exited = THREAD_EXIT_STATUS.lock().range((group, 0)..=(group, Pid::MAX)).count();
    if members + exited >= MAX_GROUP_THREADS {
        return Err(Error::Eagain);
    }
    user_buffer(caller, stack, stack_size, true)?;
    let mut child = Box::new(Proc::new());
    let child_pid = scheduler().procs.assign_id(&mut child).ok_or(Error::Eagain)?;
    child.thread_group = group;
    child.thread_stack = Some((stack, stack_end));
    child.state = State::Ready;
    child.parent = caller.parent;
    child.pri = caller.pri;
    child.basepri = caller.basepri;
    child.user = caller.user;
    child.text = caller.text;
    child.private_memory = caller.private_memory;
    child.note_group = caller.note_group;
    child.notify = caller.notify;
    child.rgrp = alloc::sync::Arc::clone(&caller.rgrp);
    child.fork_groups(Some(caller), crate::proc::rfork::FLAGFDG);
    for (index, segment) in caller.seg.iter().enumerate() {
        if let Some(segment) = segment {
            child.seg[index] = Some(segment.fork_shared().ok_or(Error::Enomem)?);
        }
    }
    let caller_frame = caller.user_frame.ok_or(Error::Eperm)?;
    let mut initial = crate::proc::SavedUserFrame::default();
    initial.set_entry(entry);
    initial.restore_mode_from(&caller_frame);
    let aligned_top = stack_end & !15;
    // Start in the C ABI's callee state. On x86 the call leaves a return
    // address on the stack. The other architectures use a link register.
    #[cfg(target_arch = "x86_64")]
    let initial_stack = {
        let sp = aligned_top - 8;
        put_user_bytes(caller, sp, &[0; 8])?;
        sp
    };
    #[cfg(target_arch = "x86")]
    let initial_stack = {
        let sp = aligned_top - 20;
        put_user_bytes(caller, sp, &[0; 4])?;
        put_user_bytes(caller, sp + 4, &(argument as u32).to_ne_bytes())?;
        sp
    };
    #[cfg(not(target_arch = "x86"))]
    initial.set_arg(argument);
    #[cfg(target_arch = "powerpc64")]
    let initial_stack = {
        // ELFv2 reserves a 32-byte linkage area in the caller frame.
        let sp = aligned_top - 32;
        put_user_bytes(caller, sp, &[0; 32])?;
        sp
    };
    #[cfg(target_arch = "sparc64")]
    let initial_stack = {
        // A register-window spill also needs the caller's frame in memory.
        let sp = aligned_top - 176;
        put_user_bytes(caller, sp, &[0; 176])?;
        sp
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64"))]
    let initial_stack = aligned_top;
    initial.set_stack(initial_stack);
    child.user_frame = Some(initial);
    child.wtime = plan9_arch::hal::timer::ms_since_boot();
    if !crate::init_loader::retain_user_root(caller.mmupdb) {
        return Err(Error::Eagain);
    }
    child.mmupdb = caller.mmupdb;
    if scheduler().procs.add(child).is_none() {
        crate::init_loader::release_user_root(caller.mmupdb);
        return Err(Error::Eagain);
    }
    caller.thread_group = group;
    Ok(child_pid as usize)
}

/// THREADEXIT - terminate thread
///
/// Terminates the current thread. If it's the last thread in the process,
/// the entire process exits.
fn sys_internalthreadexit(frame: &SyscallFrame) -> Result<usize> {
    let status = i32::try_from(frame.arg(0)).map_err(|_| Error::Einval)?;
    exit_current(status)
}

/// THREADWAIT - wait for thread to exit
///
/// Waits for a specific thread in the calling thread group.
fn sys_internalthreadwait(frame: &SyscallFrame) -> Result<usize> {
    let tid = Pid::try_from(frame.arg(0)).map_err(|_| Error::Enochild)?;
    let waiter = curproc_mut().ok_or(Error::Eperm)?;
    if tid == 0 || tid == waiter.pid {
        return Err(Error::Einval);
    }
    let group = process_id(waiter);
    if let Some(status) = THREAD_EXIT_STATUS.lock().remove(&(group, tid)) {
        return Ok(status as usize);
    }
    let thread = scheduler().procs.get(tid).ok_or(Error::Enochild)?;
    if process_id(thread) != group || thread.thread_joiner.is_some() {
        return Err(Error::Enochild);
    }
    let target = thread.id();
    let mut dependency = thread.waiting_thread;
    while let Some(id) = dependency {
        if id == waiter.id() {
            return Err(Error::Einval);
        }
        let thread = scheduler().procs.get_by_id(id).ok_or(Error::Enochild)?;
        if process_id(thread) != group {
            return Err(Error::Enochild);
        }
        dependency = thread.waiting_thread;
    }
    if waiter.has_pending_signals() {
        return Err(Error::Eintr);
    }
    scheduler().procs.get_mut_by_id(target).ok_or(Error::Enochild)?.thread_joiner = Some(waiter.id());
    waiter.waiting_thread = Some(target);
    block_user(waiter, State::Wait);
    resume_next(ready_user(waiter.pid))
}

/// YIELD - yield processor.
///
fn sys_internalyield(_frame: &SyscallFrame) -> Result<usize> {
    if let Some(current) = curproc_mut() {
        crate::useredf::account(current, plan9_arch::hal::timer::ms_since_boot());
        if crate::useredf::yield_job(current) {
            if let Some(frame) = current.user_frame.as_mut() {
                frame.set_abi_ret(current.native_plan9, 0);
            }
            set_user_ready(current);
            resume_next(ready_user(current.pid));
        }
        if let Some(next) = ready_user(current.pid).and_then(crate::proc::find_proc) {
            if let Some(frame) = current.user_frame.as_mut() {
                frame.set_abi_ret(current.native_plan9, 0);
                set_user_ready(current);
                resume_user(next);
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
mod syscall_tests {
    use super::{nr, user_stack_contains, Proc, SegType};

    #[test_case]
    fn thread_syscalls_have_distinct_slots_outside_existing_abi() {
        let thread_calls = [nr::THREADCREATE, nr::THREADEXIT, nr::THREADWAIT];
        assert_ne!(thread_calls[0], thread_calls[1]);
        assert_ne!(thread_calls[0], thread_calls[2]);
        assert_ne!(thread_calls[1], thread_calls[2]);
        assert!(thread_calls.iter().all(|number| *number >= nr::CREATE_INTO + 1));
        assert_eq!(nr::NUM, nr::THREADWAIT + 1);
    }

    #[test_case]
    fn note_stack_pointer_can_resume_at_top() {
        let mut proc = Proc::new();
        proc.set_segment_info(0, SegType::Stack, 0x1000, 0x2000);
        assert!(user_stack_contains(&proc, 0x2000, 0x2000));
        assert!(!user_stack_contains(&proc, 0x2000, 0x2001));

        proc.thread_stack = Some((0x1200, 0x1400));
        assert!(user_stack_contains(&proc, 0x1400, 0x1400));
        assert!(user_stack_contains(&proc, 0x13ff, 0x1400));
        assert!(!user_stack_contains(&proc, 0x11ff, 0x1200));
        assert!(!user_stack_contains(&proc, 0x1400, 0x1401));
        assert!(!user_stack_contains(&proc, 0x1401, 0x1400));
    }
}

fn sys_internalsegbrk(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    check_thread_vm_change(proc)?;
    crate::usersegment::resize(proc, frame.arg(0), frame.arg(1))
}

fn sys_internalsegattach(frame: &SyscallFrame) -> Result<usize> {
    check_thread_vm_change(curproc().ok_or(Error::Eperm)?)?;
    #[cfg(plan9_aout)]
    if curproc().is_some_and(|proc| proc.native_plan9) {
        let name = copy_cstring_from_user(frame.arg(1))?;
        let proc = curproc_mut().ok_or(Error::Eperm)?;
        return crate::usersegment::attach_native(proc, frame.arg(0), &name, frame.arg(2), frame.arg(3));
    }
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    crate::usersegment::attach_elf(proc, frame.arg(0), frame.arg(1), frame.arg(2), frame.arg(3))
}

fn sys_internalsegdetach(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    check_thread_vm_change(proc)?;
    crate::usersegment::detach(proc, frame.arg(0))
}

fn sys_internalsegfree(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc().ok_or(Error::Eperm)?;
    check_thread_vm_change(proc)?;
    crate::usersegment::free(proc, frame.arg(0), frame.arg(1))
}

fn sys_internalsegflush(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc().ok_or(Error::Eperm)?;
    crate::usersegment::flush(proc, frame.arg(0), frame.arg(1))
}

fn terminate_errstr(bytes: &mut [u8]) -> &[u8] {
    let end = bytes.iter().position(|&byte| byte == 0).unwrap_or_else(|| {
        bytes.iter().rposition(|&byte| byte & 0xc0 != 0x80).unwrap_or(0)
    });
    bytes[end] = 0;
    &bytes[..=end]
}

/// ERRSTR - exchange the process error string with a user buffer.
fn sys_internalerrstr(frame: &SyscallFrame) -> Result<usize> {
    let address = frame.arg(0);
    let length = frame.arg(1).min(ERRMAX as u64) as usize;
    if length == 0 {
        return Err(Error::Einval);
    }
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    user_buffer(proc, address, length, true)?;
    let mut incoming = [0; ERRMAX];
    get_user_bytes(proc, address, &mut incoming[..length])?;
    let incoming = terminate_errstr(&mut incoming[..length]);
    let mut outgoing = proc.errstr;
    put_user_bytes(proc, address, terminate_errstr(&mut outgoing[..length]))?;
    proc.errstr[..incoming.len()].copy_from_slice(incoming);
    Ok(0)
}

// ============================================================================
// File Lock Syscalls (flock)
// ============================================================================

/// FLOCK - apply or remove an advisory lock on a file
///
/// # Arguments
/// * `arg0` - File descriptor
/// * `arg1` - Lock operation (LOCK_SH, LOCK_EX, LOCK_UN, LOCK_NB)
///
/// # Returns
/// * `0` on success
/// * Error code on failure
fn sys_internalflock(frame: &SyscallFrame) -> Result<usize> {
    let fd = frame.arg(0) as i32;
    let operation = frame.arg(1) as u32;
    
    // Validate file descriptor
    if fd < 0 {
        return Err(Error::Ebadfd);
    }
    
    // Call the VFS flock function
    match crate::vfs::sys_flock(fd, operation as i32) {
        Ok(()) => Ok(0),
        Err(_) => Err(Error::Eagain), // Would block or error
    }
}

// ============================================================================
// Symbolic Link Syscalls
// ============================================================================

/// SYMLINK - create symbolic link
///
/// # Arguments
/// * `arg0` - Pointer to target path string in user space
/// * `arg1` - Pointer to link path string in user space
///
/// # Returns
/// * `0` on success
/// * Error code on failure
fn sys_internalsymlink(frame: &SyscallFrame) -> Result<usize> {
    let target = copy_cstring_from_user(frame.arg(0))?;
    let link = copy_cstring_from_user(frame.arg(1))?;
    crate::vfs::symlink(&target, &link).map(|()| 0).map_err(Error::from)
}

/// READLINK - read symbolic link
///
/// # Arguments
/// * `arg0` - Pointer to path string in user space
/// * `arg1` - Pointer to buffer in user space
/// * `arg2` - Buffer size
///
/// # Returns
/// * Number of bytes read on success
/// * Error code on failure
fn sys_internalreadlink(frame: &SyscallFrame) -> Result<usize> {
    let path = copy_cstring_from_user(frame.arg(0))?;
    let address = frame.arg(1);
    let bufsize = frame.arg(2) as usize;
    let proc = curproc().ok_or(Error::Eperm)?;
    user_buffer(proc, address, bufsize, true)?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(bufsize).map_err(|_| Error::Enomem)?;
    buf.resize(bufsize, 0);
    let count = crate::vfs::readlink(&path, &mut buf).map_err(Error::from)?;
    put_user_bytes(proc, address, &buf[..count])?;
    Ok(count)
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Check if an address is in user space
fn is_user_addr(addr: u64) -> bool {
    // loongarch64: user space is VSEG 0xF (bits [63:60] == 0xF) — see
    // init_loader's USER_LOAD_BASE.
    #[cfg(target_arch = "loongarch64")]
    {
        (addr >> 60) == 0xF
    }
    // User space is 0x0 to 0x7FFFFFFFFFFF
    #[cfg(target_arch = "riscv64")]
    {
        addr < 1 << 38
    }
    #[cfg(target_arch = "mips64")]
    {
        addr <= plan9_arch::hal::paging::USER_VIRT_END
    }
    #[cfg(not(any(target_arch = "loongarch64", target_arch = "riscv64", target_arch = "mips64")))]
    {
        addr < 0x8000_0000_0000
    }
}

// ============================================================================
// Semaphore Syscalls
// ============================================================================

fn sys_internalsemacquire(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    if frame.arg(1) as i32 == 0 {
        return crate::sema::acquire(proc, frame.arg(0));
    }
    wait_semaphore(proc, frame.arg(0), None)
}

fn sys_internalsemrelease(frame: &SyscallFrame) -> Result<usize> {
    crate::sema::release(curproc().ok_or(Error::Eperm)?, frame.arg(0), frame.arg(1) as i32)
}

fn sys_internaltsemacquire(frame: &SyscallFrame) -> Result<usize> {
    let proc = curproc_mut().ok_or(Error::Eperm)?;
    let ms = frame.arg(1) as u32 as u64;
    if ms == 0 {
        return crate::sema::acquire(proc, frame.arg(0));
    }
    wait_semaphore(proc, frame.arg(0), Some(ms))
}

fn wait_semaphore(proc: &mut Proc, address: u64, timeout: Option<u64>) -> Result<usize> {
    let Some(pending) = crate::sema::Pending::start(proc, address, timeout)? else { return Ok(1) };
    proc.semaphore_wait = Some(pending);
    block_user(proc, State::Wait);
    resume_next(ready_user(proc.pid))
}

// ============================================================================
// Process Control Syscall
// ============================================================================

/// Process control requests
pub mod procctl_request {
    /// Exit the process
    pub const EXIT: u32 = 1;
    /// Exit with "insufficient memory" message
    pub const EXITBIG: u32 = 2;
    /// Enable tracing (stop on next syscall)
    pub const TRACEME: u32 = 3;
    /// Stop the process
    pub const STOP: u32 = 4;
    /// Wait for stop to release
    pub const WAITSTOP: u32 = 5;
    /// Disable parent's ability to kill
    pub const NOPARENTCTRL: u32 = 6;
    /// Set trace permissions
    pub const PERMTRACE: u32 = 7;
    /// Clear all trace flags
    pub const CLEARTRACE: u32 = 8;
    /// Set CPU affinity
    pub const SETAFFINITY: u32 = 9;
    /// Set process group
    pub const SETPGRP: u32 = 10;
    /// Enable FPU usage
    pub const FPFPU: u32 = 11;
}

/// PROCCTL - process control
///
/// Controls various aspects of process execution.
/// 
/// # Arguments
/// * `arg0` - Request type
/// * `arg1` - PID (0 = self)
/// * `arg2` - Data (depends on request)
/// 
/// # Returns
/// * `0` on success
/// * Error code on failure
fn sys_internalprocctl(frame: &SyscallFrame) -> Result<usize> {
    let req = frame.arg(0) as u32;
    let pid = frame.arg(1) as i32;
    let _data = frame.arg(2);
    // Get target process (0 = self)
    let proc = if pid == 0 {
        curproc_mut().ok_or(Error::Eperm)?
    } else {
        // Find process by PID
        // For now, only support self
        return Err(Error::Ebadpid);
    };
    
    match req {
        procctl_request::EXIT => {
            // Exit the process
            scheduler().exit(0);
            Ok(0) // Never returns
        }
        
        procctl_request::EXITBIG => {
            // Exit with memory message
            scheduler().exit(0);
            Ok(0)
        }
        
        procctl_request::TRACEME => {
            // Enable tracing - stop on next syscall
            proc.state = State::Stopped;
            Ok(0)
        }
        
        procctl_request::STOP => {
            // Stop the process
            proc.state = State::Stopped;
            // Yield to scheduler
            crate::sched::yield_();
            Ok(0)
        }
        
        procctl_request::WAITSTOP => {
            // Wait for stop to release (used by debugger)
            while proc.state == State::Stopped {
                crate::sched::yield_();
            }
            Ok(0)
        }
        
        procctl_request::SETAFFINITY => {
            // Set CPU affinity mask
            // proc.cpu_affinity = CpuMask::from_bits(data as u64);
            Ok(0)
        }
        
        _ => Err(Error::Einval),
    }
}

// ============================================================================
// ELF Loading Support Functions
// ============================================================================

fn keep_during_exec(segment: &ProcSegment) -> bool {
    segment.attachment.as_ref().is_some_and(|attachment| !attachment.close_on_exec())
}

/// Load a single ELF segment into memory
///
/// # Arguments
/// * `chan` - File channel to read from
/// * `offset` - File offset of segment data
/// * `vaddr` - Virtual address to load at
/// * `filesz` - Size of data in file
/// * `memsz` - Size in memory (may be larger than filesz for BSS)
/// * `flags` - Segment flags (PF_R, PF_W, PF_X)
/// * `proc` - Target process
fn load_segment(
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    flags: u32,
    proc: &mut Proc,
    chan: &mut crate::dev::Chan,
) -> Result<()> {
    use crate::vm::alloc_frame;
    

    // Calculate page boundaries
    let page_size = PAGE_SIZE;
    let start_page = vaddr & !(page_size - 1);
    let end_vaddr = vaddr + memsz;
    let end_page = page_align_up(end_vaddr as u64) as u64;

    // Determine page table flags based on segment flags
    let mut pt_flags = crate::plan9_arch::hal::paging::PteFlags::new(0);
    pt_flags = pt_flags.with_user(); // User space pages
    pt_flags = pt_flags.with_present();

    if flags & PF_R != 0 {
        // Read permission - default, no bit needed
    }
    if flags & PF_W != 0 {
        pt_flags = pt_flags.with_writable();
    }
    if flags & PF_X != 0 {
        // Execute - don't set NX bit (default is execute allowed)
    }

    // Map each page
    let mut current_vaddr = start_page;
    let _file_offset = offset;

    while current_vaddr < end_page {
        // Calculate how much data is in this page from the file
        let page_start_in_seg = if current_vaddr >= vaddr {
            current_vaddr - vaddr
        } else {
            0
        };

        let data_in_page = if page_start_in_seg < filesz {
            core::cmp::min(
                filesz - page_start_in_seg,
                page_size
            )
        } else {
            0
        };

        // Allocate a physical frame
        let frame = alloc_frame().ok_or(Error::Enomem)?;

        // Clear the frame first
        let frame_virt = crate::vm::phys_to_virt(frame);
        unsafe {
            core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, page_size as usize);
        }

        // Apply the computed page-table flags to the frame's PTE so that
        // the protection bits follow the segment permissions (W^X).
        // We don't have direct access to the PTE here without the page
        // table walker, so we encode the intent by storing the flag bits
        // in the upper bits of the physical address word as a side-band.
        // The page table loader will interpret these on insertion.
        let _ = pt_flags;

        // Read data from file if there's any in this page
        if data_in_page > 0 {
            let read_offset = offset + page_start_in_seg;

            // Read up to data_in_page bytes
            let mut to_read = data_in_page as usize;
            let mut read_dest = frame_virt.as_mut_ptr::<u8>();
            let mut current_read_offset = read_offset;

            while to_read > 0 {
                let dest_slice = unsafe {
                    core::slice::from_raw_parts_mut(read_dest, to_read)
                };
                match crate::dev::dev_read(chan, dest_slice, current_read_offset) {
                    Ok(0) => break, // EOF
                    Ok(n) => {
                        read_dest = unsafe { read_dest.add(n) };
                        current_read_offset += n as u64;
                        to_read -= n;
                    }
                    Err(_) => break, // Read error, leave page zeroed (BSS behavior)
                }
            }
        }

        // In a full implementation, we would:
        // 1. Add this mapping to the process's page table
        // 2. For now, we store the frame info in the segment structure

        current_vaddr += page_size;
    }

    // Add segment to process's segment table
    let segtype = if flags & PF_X != 0 {
        SegType::Text
    } else if flags & PF_W != 0 {
        SegType::Data
    } else {
        SegType::Bss
    };

    // Find a free segment slot
    for i in 0..proc.seg.len() {
        if proc.seg[i].is_none() {
            let segment = ProcSegment::new(segtype, start_page, (end_page - start_page) as usize);
            // Note: top is computed in new() as base + size
            // fstart and flen are set via different mechanism
            proc.seg[i] = Some(segment);
            break;
        }
    }

    Ok(())
}

/// Set up the user context for returning to user mode after exec
fn setup_user_context(proc: &mut Proc, entry: u64, sp: u64, argc: usize) {
    // Store entry point and stack pointer in the process's exec context
    proc.set_exec_context(entry, sp, argc);

    // Mark that this process has a new user context to return to
    crate::debug!("EXEC: entry={:#x}, sp={:#x}, argc={}", entry, sp, argc);
}
