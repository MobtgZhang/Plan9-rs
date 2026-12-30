//! Process Tests
//!
//! Tests for process management including state transitions.

use alloc::boxed::Box;
use crate::proc::{Proc, ProcId, ProcTable, State, Waitq};

#[test_case]
fn cpu_affinity_covers_all_slots() {
    use crate::proc::{CpuMask, WiredInfo, NCPU};

    let last = NCPU - 1;
    let mut affinity = WiredInfo::new();
    assert_eq!(affinity.cpu_mask.count(), NCPU);
    assert!(affinity.can_run_on(last));
    assert!(!affinity.can_run_on(NCPU));

    let mut mask = CpuMask::single(last);
    mask.set(NCPU);
    affinity.wire_to_mask(mask);
    assert!(affinity.wired);
    assert_eq!(mask.count(), 1);
    assert_eq!(mask.first(), Some(last));
    assert!(affinity.can_run_on(last));
    if last > 0 {
        assert!(!affinity.can_run_on(0));
    }
    mask.clear(last);
    assert_eq!(mask.first(), None);
    affinity.unwire();
    assert_eq!(affinity.cpu_mask.count(), NCPU);
}

#[test_case]
fn fork_group_allocation_failure_preserves_parent_and_releases_partial_copy() {
    use crate::{dev, heap, proc, vfs};

    let mut parent = Proc::new();
    parent.fork_groups(None, 0).unwrap();
    parent.groups.extend_from_slice(&[7, 9]);
    parent.cwd_path.extend_from_slice(b"/work");
    let mut directory = dev::Chan::new(usize::MAX, dev::Qid::new(1, 0, dev::qidtype::DIR), 0);
    directory.namespace_path = Some(parent.cwd_path.clone());
    parent.dot = Some(Box::new(vfs::DevChanAdapter::new(directory)));
    let parent_files = parent.fgrp.as_ref().unwrap();
    for fd in 0..2 {
        let file = dev::Chan::new(usize::MAX, dev::Qid::new(2 + fd as u64, 0, 0), 0);
        assert_eq!(parent_files.alloc_fd_with_exec_mode(Box::new(vfs::DevChanAdapter::new(file)), fd == 1), fd);
    }
    let parent_descriptor = parent_files.get_channel(1).unwrap().unwrap().open_id().unwrap();
    let result = heap::fail_allocation_on(1, || parent_files.get_channel(1));
    assert!(matches!(result, Err(proc::Error::Enomem)));

    for flags in [0, proc::rfork::FLAGFDG, proc::rfork::EMPTY_FD] {
        let mut child = Proc::new();
        let start = heap::stats();
        child.fork_groups(Some(&parent), flags).unwrap();
        let allocations = heap::stats().allocs - start.allocs;
        assert_eq!(child.groups, parent.groups);
        assert_eq!(child.cwd_path, parent.cwd_path);
        let child_files = child.fgrp.as_ref().unwrap();
        if flags == proc::rfork::EMPTY_FD {
            assert!(!child_files.has_channel(1));
        } else {
            assert_eq!(child_files.get_channel(1).unwrap().unwrap().open_id(), Some(parent_descriptor));
            if flags == 0 {
                child_files.close_exec();
                assert!(!child_files.has_channel(1));
                assert!(child_files.has_channel(0));
            }
        }
        drop(child);

        let live = heap::stats().live_bytes;
        for nth in 1..=allocations {
            let mut rejected = Proc::new();
            let result = heap::fail_allocation_on(nth, || rejected.fork_groups(Some(&parent), flags));
            assert!(matches!(result, Err(proc::Error::Enomem)), "allocation {nth}");
            drop(rejected);
            assert_eq!(heap::stats().live_bytes, live, "allocation {nth}");
            assert_eq!(parent_files.get_channel(1).unwrap().unwrap().open_id(), Some(parent_descriptor));
        }
    }
}

#[test_case]
fn chdir_allocation_failure_preserves_process_and_namespace_directory() {
    use crate::{dev, heap, syscall};

    let mut proc = Proc::new();
    proc.fork_groups(None, 0).unwrap();
    let directory = |qid, path: &[u8]| {
        let mut channel = dev::Chan::new(usize::MAX, dev::Qid::new(qid, 0, dev::qidtype::DIR), 0);
        channel.namespace_path = Some(path.to_vec());
        channel
    };
    syscall::change_directory(&mut proc, directory(1, b"/old"), b"/old").unwrap();
    let cwd = |proc: &Proc| proc.dot.as_deref().unwrap().dev_chan().unwrap().qid.path;
    let namespace_cwd = |proc: &Proc| {
        proc.pgrp.as_ref().unwrap().namespace().unwrap().dot.as_ref().unwrap().qid.path
    };
    let used = heap::stats().live_bytes;
    for allocation in 1..=3 {
        let target = directory(2, b"/new");
        let result = heap::fail_allocation_on(allocation, || syscall::change_directory(&mut proc, target, b"/new"));
        assert_eq!(result, Err(syscall::Error::Enomem));
        assert_eq!(proc.cwd_path, b"/old");
        assert_eq!(cwd(&proc), 1);
        assert_eq!(namespace_cwd(&proc), 1);
        assert_eq!(heap::stats().live_bytes, used);
    }
    syscall::change_directory(&mut proc, directory(2, b"/new"), b"/new").unwrap();
    assert_eq!(proc.cwd_path, b"/new");
    assert_eq!(cwd(&proc), 2);
    assert_eq!(namespace_cwd(&proc), 2);
}

#[test_case]
fn user_root_releases_frames_after_last_reference() {
    use crate::init_loader::{alloc_user_root, release_user_root, retain_user_root};

    let available = crate::vm::free_frames();
    let root = alloc_user_root().unwrap();
    let remaining = crate::vm::free_frames();
    assert!(remaining < available);
    assert!(retain_user_root(root));
    release_user_root(root);
    assert_eq!(crate::vm::free_frames(), remaining);
    release_user_root(root);
    assert_eq!(crate::vm::free_frames(), available);
    assert!(!retain_user_root(root));
}

#[test_case]
fn new_process_is_not_runnable() {
    let proc = Proc::new();
    assert_eq!(proc.state, State::Dead);
    assert!(!proc.is_runnable());
}

#[test_case]
fn only_ready_or_running_processes_are_runnable() {
    let mut proc = Proc::new();
    for state in [State::Ready, State::Running] {
        proc.state = state;
        assert!(proc.is_runnable());
    }
    for state in [State::Wakeme, State::Moribund, State::Dead] {
        proc.state = state;
        assert!(!proc.is_runnable());
    }
}

#[test_case]
fn reused_pid_cannot_resolve_an_old_proc_qid() {
    let mut table = ProcTable::new();
    assert_eq!(table.assign_id(&mut Proc::new()), Some(1));
    let mut original = Box::new(Proc::new());
    let pid = table.assign_id(&mut original).unwrap();
    assert_eq!(pid, 2);
    let id = original.id();
    let saved_qid = id.qid_path(4);
    assert_eq!(table.add(original), Some(pid));
    assert!(table.get_by_id(ProcId::from_qid(saved_qid)).is_some());
    table.remove(pid).unwrap();

    table.restart_pid_range_for_test();
    let mut replacement = Box::new(Proc::new());
    assert_eq!(table.assign_id(&mut replacement), Some(pid));
    let current = replacement.id();
    assert_eq!(table.add(replacement), Some(pid));
    assert_ne!(saved_qid, current.qid_path(4));
    assert!(table.get_by_id(ProcId::from_qid(saved_qid)).is_none());
    assert!(table.get_mut_by_id(id).is_none());
    assert!(table.get_mut_by_id(current).is_some());
}

#[test_case]
fn restarted_init_cannot_resolve_an_old_proc_qid() {
    let mut table = ProcTable::new();
    let mut original = Box::new(Proc::new());
    assert_eq!(table.assign_id(&mut original), Some(1));
    let previous = original.id();
    let saved_qid = previous.qid_path(4);
    assert_eq!(table.add(original), Some(1));
    table.remove(1).unwrap();

    table.restart_pid_range_for_test();
    assert_eq!(table.assign_id(&mut Proc::new()), Some(2));
    let mut replacement = Box::new(Proc::new());
    let current = previous.next_init_generation().unwrap();
    replacement.set_id(current);
    assert_eq!(table.add(replacement), Some(1));
    assert!(table.get_by_id(ProcId::from_qid(saved_qid)).is_none());
    assert!(table.get_by_id(current).is_some());
}

#[test_case]
fn pid_wrap_preserves_note_group_and_unread_child_exit() {
    let mut table = ProcTable::new();
    let mut leader = Box::new(Proc::new());
    let leader_pid = table.assign_id(&mut leader).unwrap();
    let mut child = Box::new(Proc::new());
    let child_pid = table.assign_id(&mut child).unwrap();
    let mut parent = Box::new(Proc::new());
    table.assign_id(&mut parent).unwrap();
    parent.note_group = leader.id();
    parent.waitq = Some(Box::new(Waitq::new(child_pid, 0, 0)));
    assert!(table.add(parent).is_some());

    table.restart_pid_range_for_test();
    let mut replacement = Proc::new();
    let pid = table.assign_id(&mut replacement).unwrap();
    assert!(pid > child_pid && child_pid > leader_pid);
}
