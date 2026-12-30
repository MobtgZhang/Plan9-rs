#![no_std]
#![no_main]

extern crate alloc;

use alloc::{collections::{BTreeMap, BTreeSet}, format, string::String, vec::Vec};
use cmd::{arg, syscall, DirReader};
use linked_list_allocator::LockedHeap;

const STATE: &str = "/run/openrc";
const RUNLEVELS: &str = "/etc/runlevels";
const SCRIPTS: &str = "/etc/init.d";
const LOCK: &[u8] = b"/srv/openrc.lock\0";
const BOOT: &[u8] = b"/srv/openrc.boot\0";
const ORCLOSE: u32 = 0x40;
const TEMPORARY_FAILURE: i32 = 75;
const HEAP_SIZE: usize = 256 * 1024;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

type Result<T> = core::result::Result<T, String>;

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    unsafe { ALLOCATOR.lock().init(core::ptr::addr_of_mut!(HEAP).cast(), HEAP_SIZE) };
    let args: Vec<_> = (0..argc as usize).filter_map(|i| arg(argc as usize, argv as _, i)).collect();
    match run(&args) {
        Ok(()) => syscall::exit(0),
        Err(error) => {
            syscall::write_all(2, format!("{}: {error}\n", args.first().unwrap_or(&"openrc")).as_bytes());
            syscall::exit(1)
        }
    }
}

fn run(args: &[&str]) -> Result<()> {
    let name = args.first().and_then(|path| path.rsplit('/').next()).unwrap_or("openrc");
    let options = args.get(1..).unwrap_or_default();
    if name == "rc-status" {
        if args.len() != 1 {
            return Err("usage: rc-status".into());
        }
        for service in entries(SCRIPTS)? {
            let status = if exists(&format!("{STATE}/{service}")) { "started" } else { "stopped" };
            cmd::outln(&format!("{service} [{status}]"));
        }
        return Ok(());
    }
    if syscall::getuid() != 0 {
        return Err("root privileges required".into());
    }
    let monitor = name == "openrc" && options == ["monitor"];
    let mut retries = if monitor { 0 } else { 100 };
    let lock = loop {
        let fd = syscall::create3(LOCK.as_ptr(), syscall::OWRITE | syscall::OEXCL | syscall::OCEXEC | ORCLOSE, 0o600);
        match fd {
            0.. => break fd,
            syscall::EEXIST if retries > 0 => {
                retries -= 1;
                syscall::sleep_ms(50);
            }
            syscall::EEXIST | syscall::ENOMEM | syscall::EAGAIN => {
                if !monitor {
                    syscall::write_all(2, b"openrc: service lock temporarily unavailable\n");
                }
                syscall::exit(TEMPORARY_FAILURE);
            }
            _ => return Err("cannot acquire the service lock".into()),
        }
    };
    let result = prepare_state().and_then(|()| dispatch(name, options));
    syscall::close(lock);
    result
}

fn dispatch(name: &str, args: &[&str]) -> Result<()> {
    match (name, args) {
        ("openrc", ["boot"]) => start_runlevel("boot"),
        ("openrc", [] | ["default"]) => start_runlevel("default"),
        ("openrc", ["monitor"]) => monitor(),
        ("openrc", ["shutdown"]) => stop_all(),
        ("rc-service", [service, action @ ("start" | "stop" | "restart" | "status")]) if valid_name(service) => {
            let running = running()?;
            match *action {
                "status" => {
                    let script = load(service)?;
                    if !running.contains_key(*service) { return Err(format!("{service} is stopped")); }
                    if script.check_status {
                        run_script(service, "status")?;
                    }
                    cmd::outln(&format!("{service} is started"));
                    Ok(())
                }
                "start" => start(&[*service]),
                "stop" => stop_one(service, &running),
                _ => {
                    stop_one(service, &running)?;
                    start(&[*service])
                }
            }
        }
        ("rc-update", ["show"]) => {
            for level in ["boot", "default"] {
                for name in entries(&format!("{RUNLEVELS}/{level}"))? {
                    cmd::outln(&format!("{name} {level}"));
                }
            }
            Ok(())
        }
        ("rc-update", [action @ ("add" | "del"), service] |
                      [action @ ("add" | "del"), service, "default"])
            if valid_name(service) => update(action, service, "default"),
        ("rc-update", [action @ ("add" | "del"), service, "boot"])
            if valid_name(service) => update(action, service, "boot"),
        ("reboot" | "shutdown" | "poweroff", [] | ["now"] | ["-r", "now"] | ["-h", "now"] | ["-p", "now"]) => {
            if name != "shutdown" && !args.is_empty() {
                return Err(format!("usage: {name}"));
            }
            let action: &[u8] = if name == "reboot" || args.first() == Some(&"-r") { b"reboot" } else { b"poweroff" };
            let fd = syscall::open(c"/dev/powerctl".as_ptr().cast(), syscall::OWRITE | syscall::OCEXEC);
            if fd < 0 {
                return Err("cannot open /dev/powerctl".into());
            }
            let result = stop_all().and_then(|()| {
                syscall::write(fd, action.as_ptr(), action.len());
                Err("platform power operation failed".into())
            });
            syscall::close(fd);
            result
        }
        ("rc-service", _) => Err("usage: rc-service service start|stop|restart|status".into()),
        ("rc-update", _) => Err("usage: rc-update show | rc-update add|del service [boot|default]".into()),
        ("shutdown", _) => Err("usage: shutdown [-r|-h|-p] now".into()),
        ("openrc", _) => Err("usage: openrc [boot|default|monitor|shutdown]".into()),
        _ => Err(format!("usage: {name}")),
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
        && !name.starts_with('.')
}

fn entries(path: &str) -> Result<BTreeSet<String>> {
    let fd = cmd::open_read(path);
    if fd < 0 {
        return Err(format!("cannot open {path}"));
    }
    let mut reader = DirReader::new(fd);
    let mut names = BTreeSet::new();
    while let Some((name, mode)) = reader.next_entry() {
        if mode & syscall::DMDIR == 0 {
            if let Ok(name) = core::str::from_utf8(name) {
                if valid_name(name) {
                    names.insert(name.into());
                }
            }
        }
    }
    syscall::close(fd);
    Ok(names)
}

fn exists(path: &str) -> bool {
    let path = syscall::make_cstr(path);
    let mut stat = [0; 512];
    syscall::stat(path.as_ptr(), stat.as_mut_ptr(), stat.len()) >= 0
}

fn read(path: &str, limit: usize) -> Result<String> {
    let fd = cmd::open_read(path);
    if fd < 0 {
        return Err(format!("cannot open {path}"));
    }
    let mut bytes = Vec::new();
    let mut chunk = [0; 512];
    let result = loop {
        let count = syscall::read(fd, chunk.as_mut_ptr(), chunk.len());
        if count == 0 { break String::from_utf8(bytes).map_err(|_| format!("invalid UTF-8 in {path}")); }
        if count < 0 || bytes.len() + count as usize > limit { break Err(format!("cannot read {path}")); }
        bytes.extend_from_slice(&chunk[..count as usize]);
    };
    syscall::close(fd);
    result
}

fn create(path: &str, contents: &[u8]) -> Result<()> {
    let path_c = syscall::make_cstr(path);
    let fd = syscall::create3(path_c.as_ptr(), syscall::OWRITE | syscall::OEXCL, 0o644);
    if fd < 0 {
        return Err(format!("cannot create {path}"));
    }
    let written = contents.is_empty() || syscall::write(fd, contents.as_ptr(), contents.len()) == contents.len() as i64;
    syscall::close(fd);
    if written { Ok(()) } else {
        let _ = remove(path);
        Err(format!("cannot write {path}"))
    }
}

fn remove(path: &str) -> Result<()> {
    if syscall::remove(syscall::make_cstr(path).as_ptr()) < 0 {
        return Err(format!("cannot remove {path}"));
    }
    Ok(())
}

fn prepare_state() -> Result<()> {
    if exists("/srv/openrc.boot") {
        return Ok(());
    }
    for name in entries(STATE)? {
        remove(&format!("{STATE}/{name}"))?;
    }
    // The service directory lives in the kernel. This marker survives PID 1
    // recovery but disappears at reboot, even if the root was checkpointed.
    let fd = syscall::create3(BOOT.as_ptr(), syscall::OWRITE | syscall::OEXCL, 0o600);
    if fd < 0 { return Err("cannot initialize service state".into()); }
    syscall::close(fd);
    Ok(())
}

fn update(action: &str, name: &str, level: &str) -> Result<()> {
    let path = format!("{RUNLEVELS}/{level}/{name}");
    if action == "add" {
        load(name)?;
        if !exists(&path) { create(&path, b"")?; }
    } else if exists(&path) {
        remove(&path)?;
    }
    Ok(())
}

#[derive(Default)]
struct Service {
    need: BTreeSet<String>,
    after: BTreeSet<String>,
    check_status: bool,
}

fn load(name: &str) -> Result<Service> {
    let script = read(&format!("{SCRIPTS}/{name}"), 24 * 1024)?;
    let mut dependencies = Service::default();
    for line in script.lines() {
        if line == "# check status" {
            dependencies.check_status = true;
            continue;
        }
        let (names, set) = if let Some(names) = line.strip_prefix("# need ") {
            (names, &mut dependencies.need)
        } else if let Some(names) = line.strip_prefix("# after ") {
            (names, &mut dependencies.after)
        } else {
            continue;
        };
        for name in names.split_whitespace() {
            if !valid_name(name) {
                return Err(format!("invalid dependency {name}"));
            }
            set.insert(name.into());
        }
    }
    Ok(dependencies)
}

fn running() -> Result<BTreeMap<String, u64>> {
    let mut running = BTreeMap::new();
    for service in entries(STATE)? {
        let order = read(&format!("{STATE}/{service}"), 32)?.parse()
            .map_err(|_| format!("invalid state for {service}"))?;
        running.insert(service, order);
    }
    Ok(running)
}

fn start_runlevel(level: &str) -> Result<()> {
    let names = entries(&format!("{RUNLEVELS}/{level}"))?;
    start(&names.iter().map(String::as_str).collect::<Vec<_>>())
}

fn monitor() -> Result<()> {
    let running = running()?;
    let mut failure = None;
    for name in running.keys() {
        let result = load(name).and_then(|service| {
            if service.check_status {
                start(&[name])?;
            }
            Ok(())
        });
        if let Err(error) = result {
            failure = Some(error);
        }
    }
    failure.map_or(Ok(()), Err)
}

fn start(names: &[&str]) -> Result<()> {
    let mut running = running()?;
    let mut stale = BTreeMap::new();
    let mut graph = BTreeMap::new();
    let mut visited = BTreeSet::new();
    let mut pending: Vec<_> = names.iter().map(|name| String::from(*name)).collect();
    while let Some(name) = pending.pop() {
        if !visited.insert(name.clone()) {
            continue;
        }
        let service = load(&name)?;
        pending.extend(service.need.iter().cloned());
        if service.check_status && running.contains_key(&name) {
            match run_script_status(&name, "status")? {
                0 => {}
                3 => {
                    stale.insert(name.clone(), running.remove(&name).unwrap());
                }
                status => return Err(format!("{name} status exited with status {status}")),
            }
        }
        if !running.contains_key(&name) {
            graph.insert(name, service);
        }
    }
    let mut ready: BTreeSet<_> = running.keys().cloned().collect();
    let mut order = Vec::new();
    while !graph.is_empty() {
        let name = graph.iter().find_map(|(name, service)| {
            (service.need.is_subset(&ready)
                && service.after.iter().all(|dep| !graph.contains_key(dep)))
                .then(|| name.clone())
        }).ok_or_else(|| String::from("service dependency cycle"))?;
        graph.remove(&name);
        ready.insert(name.clone());
        order.push(name);
    }
    let mut failure = None;
    let mut serial = running.values().chain(stale.values()).copied().max().unwrap_or(0);
    for name in order {
        let result = load(&name).and_then(|service| {
            if let Some(dep) = service.need.iter().find(|dep| !running.contains_key(*dep)) {
                return Err(format!("{name}: required service {dep} failed"));
            }
            run_script(&name, "start")?;
            // Keep the prior marker across a failed restart so the next
            // monitor pass can retry. A successful restart retains its
            // position in the shutdown order.
            if let Some(order) = stale.remove(&name) {
                running.insert(name, order);
                return Ok(());
            }
            serial += 1;
            if let Err(error) = create(&format!("{STATE}/{name}"), format!("{serial}").as_bytes()) {
                let _ = run_script(&name, "stop");
                return Err(error);
            }
            running.insert(name, serial);
            Ok(())
        });
        if let Err(error) = result {
            cmd::outln(&format!("openrc: {error}"));
            failure = Some(error);
        }
    }
    failure.map_or(Ok(()), Err)
}

fn stop_one(name: &str, running: &BTreeMap<String, u64>) -> Result<()> {
    load(name)?;
    if !running.contains_key(name) { return Ok(()); }
    for service in running.keys() {
        if load(service)?.need.contains(name) {
            return Err(format!("{service} still depends on {name}"));
        }
    }
    run_script(name, "stop")?;
    remove(&format!("{STATE}/{name}"))
}

fn stop_all() -> Result<()> {
    let mut running = running()?;
    let mut order: Vec<_> = running.iter().map(|(name, &serial)| (serial, name.clone())).collect();
    order.sort_unstable_by(|a, b| b.cmp(a));
    let mut failure = None;
    for (_, name) in order {
        match stop_one(&name, &running) {
            Ok(()) => { running.remove(&name); }
            Err(error) => failure = Some(error),
        }
    }
    failure.map_or(Ok(()), Err)
}

fn run_script(name: &str, action: &str) -> Result<()> {
    match run_script_status(name, action)? {
        0 => Ok(()),
        status => Err(format!("{name} {action} exited with status {status}")),
    }
}

fn run_script_status(name: &str, action: &str) -> Result<i64> {
    let script = syscall::make_cstr(&format!("{SCRIPTS}/{name}"));
    let action_c = syscall::make_cstr(action);
    let rc = c"/rc/bin/rc".as_ptr().cast();
    let conf = syscall::make_cstr(&format!("/etc/conf.d/{name}"));
    let argv = [rc, script.as_ptr(), action_c.as_ptr(), conf.as_ptr(), core::ptr::null()];
    let pid = syscall::rfork(syscall::RFPROC | syscall::RFFDG | syscall::RFENVG | syscall::RFNOTEG);
    if pid == 0 {
        syscall::chdir(c"/".as_ptr().cast());
        syscall::exec(rc, argv.as_ptr());
        syscall::exit(127);
    }
    if pid < 0 { return Err(format!("cannot start {name} script")); }
    loop {
        match syscall::wait(pid as i32) {
            syscall::EINTR => continue,
            status => return Ok(status),
        }
    }
}
