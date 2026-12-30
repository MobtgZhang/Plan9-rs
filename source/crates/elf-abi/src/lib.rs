#![no_std]

//! Interface between the Plan9-rs kernel and freestanding ELF programs.

#[cfg(feature = "image")]
extern crate alloc;

#[cfg(feature = "image")]
pub mod image;

/// Selected negative syscall results exposed by the C system library.
pub mod error {
    pub const EBADFD: i64 = -4;
    pub const ENOENT: i64 = -12;
    pub const ENOTSUP: i64 = -38;
    pub const EROFS: i64 = -39;
}

/// Syscall numbers for Plan9-rs ELF programs.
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

    pub const CHANGE_PASSWORD: usize = 78;
    pub const UPDATE_ACCOUNT: usize = 79;
    pub const UPDATE_GROUP: usize = 80;
    pub const PIPE_SHUTDOWN_WRITE: usize = 81;
    pub const OPEN_INTO: usize = 82;
    pub const CREATE_INTO: usize = 83;
    /// threadcreate - create thread
    pub const THREADCREATE: usize = 84;
    /// threadexit - terminate thread
    pub const THREADEXIT: usize = 85;
    /// threadwait - wait for thread
    pub const THREADWAIT: usize = 86;
    /// rename - move an entry on the same filesystem without replacing an existing name
    pub const RENAME: usize = 87;
    /// Reap an exited child, or return EAGAIN while a matching child is live.
    pub const WAIT_NONBLOCK: usize = 88;
    /// Read from a pipe or network data channel with a deadline in milliseconds (arg3).
    pub const READ_TIMEOUT: usize = 89;
    /// Write to a pipe or network data channel with a deadline in milliseconds (arg3).
    pub const WRITE_TIMEOUT: usize = 90;
    pub const NUM: usize = WRITE_TIMEOUT + 1;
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
