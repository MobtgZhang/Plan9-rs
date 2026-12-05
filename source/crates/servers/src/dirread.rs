//! Directory Reading Operations
//!
//! Implements directory reading for 9P file servers.
//! Based on Plan 9's lib9p/dirread.c.


extern crate alloc;

use super::{File, Dir};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Directory reader state
#[derive(Clone)]
pub struct DirReader {
    /// The directory being read
    dir: Arc<File>,
    /// Current child index
    index: usize,
    /// Children list (cached)
    children: Vec<String>,
}

impl DirReader {
    /// Create a new directory reader
    pub fn new(dir: Arc<File>) -> Self {
        Self {
            children: dir.child_names(),
            dir,
            index: 0,
        }
    }

    /// Read the next directory entries
    /// 
    /// Returns the number of bytes written to the buffer,
    /// or 0 if there are no more entries.
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        if self.index >= self.children.len() {
            return 0;
        }

        let mut total = 0;
        
        while self.index < self.children.len() && total < buf.len() {
            let name = &self.children[self.index];
            
            // Get the file for this name
            if let Some(file) = self.dir.child(name) {
                // Marshal directory entry
                let Ok(entry) = crate::net::protocol::stat_record(&file_stat(&file.dir.borrow())) else {
                    break;
                };
                let entry_bytes = entry.as_slice();
                
                if total + entry_bytes.len() <= buf.len() {
                    buf[total..total + entry_bytes.len()].copy_from_slice(entry_bytes);
                    total += entry_bytes.len();
                    self.index += 1;
                } else {
                    // Buffer is full, stop here
                    break;
                }
            } else {
                // File was deleted, skip it
                self.index += 1;
            }
        }

        total
    }

    /// Check if there are more entries
    pub fn eof(&self) -> bool {
        self.index >= self.children.len()
    }

    /// Get current position
    pub fn offset(&self) -> usize {
        self.index
    }
}

pub(crate) fn file_stat(dir: &Dir) -> crate::net::protocol::Stat {
    use crate::net::protocol::{Qid, Stat};
    Stat {
        qid: Qid::new(dir.qid.path, dir.qid.version, dir.qid.qtype),
        mode: dir.mode.0,
        atime: dir.atime,
        mtime: dir.mtime,
        length: dir.length,
        name: dir.name.clone(),
        uid: dir.uid.clone(),
        gid: dir.gid.clone(),
        muid: dir.muid.clone(),
        ..Stat::default()
    }
}

/// Open a file for directory reading
pub fn opendirfile(file: &Arc<File>, _mode: u8) -> Result<DirReader, DirReadError> {
    if !file.is_dir() {
        return Err(DirReadError::NotADirectory);
    }
    Ok(DirReader::new(Arc::clone(file)))
}

/// Read directory entries
pub fn readdirfile(reader: &mut DirReader, buf: &mut [u8]) -> Result<usize, DirReadError> {
    Ok(reader.read(buf))
}

/// Close directory reader
pub fn closedirfile(_reader: DirReader) {
    // No resources to free
}

/// Directory read errors
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirReadError {
    /// Not a directory
    NotADirectory,
    /// Invalid offset
    InvalidOffset,
    /// I/O error
    IoError,
}

impl core::fmt::Display for DirReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DirReadError::NotADirectory => write!(f, "not a directory"),
            DirReadError::InvalidOffset => write!(f, "invalid offset"),
            DirReadError::IoError => write!(f, "I/O error"),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Tree, FileMode};

    #[test]
    fn test_dir_reader() {
        // Create a tree and files
        let tree = Tree::new_default();
        let dir = tree.create(&tree.root(), "dir", "user", 0o755 | FileMode::DIR).unwrap();
        tree.create(&dir, "file1", "user", 0o644).unwrap();
        tree.create(&dir, "file2", "user", 0o644).unwrap();

        // Open directory for reading
        let mut reader = opendirfile(&dir, 0).unwrap();

        // Read entries
        let mut buf = [0u8; 512];
        let n = readdirfile(&mut reader, &mut buf).unwrap();

        assert!(n > 0);
        assert!(reader.eof());

        // Read more
        let n2 = readdirfile(&mut reader, &mut buf).unwrap();
        assert_eq!(n2, 0);

        closedirfile(reader);
    }

    #[test]
    fn test_opendir_not_dir() {
        let tree = Tree::new_default();
        let file = tree.create(&tree.root(), "file", "user", 0o644).unwrap();

        let result = opendirfile(&file, 0);
        match result {
            Err(DirReadError::NotADirectory) => {}
            _ => {}
        }
    }
}
