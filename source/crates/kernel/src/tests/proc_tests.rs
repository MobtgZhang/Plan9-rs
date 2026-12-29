//! Process Tests
//!
//! Tests for process management including state transitions.

use alloc::boxed::Box;
use crate::proc::{Proc, ProcId, ProcTable, State, Waitq};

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
