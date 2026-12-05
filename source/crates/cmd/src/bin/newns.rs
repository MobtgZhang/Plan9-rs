#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use cmd::{arg, namespace, syscall};
use linked_list_allocator::LockedHeap;

const HEAP_SIZE: usize = 512 * 1024;
const MAX_FILE_SIZE: usize = 32 * 1024;
const MAX_INCLUDES: usize = 8;
const MAX_WORD_SIZE: usize = 255;
const NOT_FOUND: i64 = -12;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    unsafe {
        ALLOCATOR.lock().init(core::ptr::addr_of_mut!(HEAP).cast(), HEAP_SIZE);
    }
    match run(argc as usize, argv as *const *const u8) {
        Ok(()) => syscall::exit(0),
        Err(error) => {
            syscall::write_all(2, b"newns: ");
            syscall::write_all(2, error.as_bytes());
            syscall::write_all(2, b"\n");
            syscall::exits("newns");
        }
    }
}

fn run(argc: usize, argv: *const *const u8) -> Result<(), &'static str> {
    let usage = "usage: newns [-ad] [-n file] [command [args...]]";
    let mut add = false;
    let mut debug = false;
    let mut file = "/lib/namespace";
    let mut command = 1;
    while let Some(option) = arg(argc, argv, command).and_then(|value| value.strip_prefix('-')) {
        command += 1;
        if option == "-" {
            break;
        }
        for (index, byte) in option.bytes().enumerate() {
            match byte {
                b'a' => add = true,
                b'd' => debug = true,
                b'n' => {
                    file = &option[index + 1..];
                    if file.is_empty() {
                        file = arg(argc, argv, command).ok_or(usage)?;
                        command += 1;
                    }
                    break;
                }
                _ => return Err(usage),
            }
        }
    }
    let rules = read_rules(file)?.ok_or("cannot open namespace file")?;
    let rpc = syscall::open(namespace::FACTOTUM_RPC.as_ptr(), syscall::ORDWR | syscall::OCEXEC);
    let result = build_namespace(rules, add, debug, rpc);
    if rpc >= 0 {
        syscall::close(rpc);
    }
    result?;
    if command >= argc {
        let args = [b"/bin/rc\0".as_ptr(), b"-i\0".as_ptr(), core::ptr::null()];
        syscall::exec(args[0], args.as_ptr());
    } else {
        let program = arg(argc, argv, command).ok_or(usage)?;
        let args = unsafe { argv.add(command) };
        let direct = syscall::make_cstr(path(program)?);
        syscall::exec(direct.as_ptr(), args);
        if !program.starts_with(['/', '#']) && !program.starts_with("./") && !program.starts_with("../") {
            let absolute = format!("/bin/{program}");
            let binary = syscall::make_cstr(path(&absolute)?);
            syscall::exec(binary.as_ptr(), args);
        }
    }
    Err("cannot execute command")
}

fn build_namespace(rules: String, add: bool, debug: bool, rpc: i64) -> Result<(), &'static str> {
    let mut cwd = [0; 256];
    let previous_cwd = syscall::getcwd(&mut cwd);
    let flags = if add { syscall::RFNAMEG } else { syscall::RFCNAMEG | syscall::RFENVG };
    if syscall::rfork(flags) < 0 {
        return Err("cannot create private namespace");
    }
    if !add {
        let mut user = [0; 32];
        let length = syscall::getuser(&mut user);
        let len = usize::try_from(length).ok().filter(|&len| len <= user.len()).ok_or("cannot read current user")?;
        let user = core::str::from_utf8(&user[..len]).map_err(|_| "invalid current user")?.trim_end_matches('\0');
        let entry = cmd::passwd::lookup_name(user);
        let default_home = format!("/usr/{user}");
        let home = entry.as_ref().map_or(default_home.as_str(), |account| account.home_str());
        set_env(b"#e/user\0", user)?;
        set_env(b"#e/home\0", home)?;
    }
    let changed_cwd = apply_rules(&rules, 0, debug, rpc)?;
    if !add && !changed_cwd && (previous_cwd < 0 || syscall::chdir(cwd.as_ptr()) < 0) {
        syscall::chdir(b"/\0".as_ptr());
    }
    Ok(())
}

fn set_env(name: &[u8], value: &str) -> Result<(), &'static str> {
    let fd = syscall::create3(name.as_ptr(), syscall::OWRITE, 0o664);
    if fd < 0 {
        return Err("cannot create environment entry");
    }
    let mut value = String::from(value);
    value.push('\0');
    let count = syscall::write(fd, value.as_ptr(), value.len());
    syscall::close(fd);
    if count != value.len() as i64 {
        return Err("cannot write environment entry");
    }
    Ok(())
}

fn read_rules(file: &str) -> Result<Option<String>, &'static str> {
    let file = syscall::make_cstr(path(file)?);
    let fd = syscall::open(file.as_ptr(), syscall::OREAD | syscall::OCEXEC);
    if fd == NOT_FOUND {
        return Ok(None);
    }
    if fd < 0 {
        return Err("cannot open namespace file");
    }
    let mut text = Vec::new();
    let mut chunk = [0; 512];
    let result = loop {
        match syscall::read(fd, chunk.as_mut_ptr(), chunk.len()) {
            0 => break String::from_utf8(text).map(Some).map_err(|_| "invalid namespace file encoding"),
            syscall::EINTR => continue,
            count if count > 0 && text.len() + count as usize <= MAX_FILE_SIZE => {
                text.extend_from_slice(&chunk[..count as usize]);
            }
            _ => break Err("cannot read namespace file or it exceeds 32 KiB"),
        }
    };
    syscall::close(fd);
    result
}

fn apply_rules(rules: &str, depth: usize, debug: bool, rpc: i64) -> Result<bool, &'static str> {
    let mut changed_cwd = false;
    for line in rules.lines().map(str::trim_start).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let words = split_args(line)?;
        let args: Vec<&str> = words.iter().map(String::as_str).collect();
        let result = match args.as_slice() {
            [".", file] => {
                if depth == MAX_INCLUDES {
                    return Err("namespace include nesting exceeds limit");
                }
                if let Some(included) = read_rules(file)? {
                    changed_cwd |= apply_rules(&included, depth + 1, debug, rpc)?;
                }
                continue;
            }
            ["clear"] => syscall::rfork(syscall::RFCNAMEG),
            ["cd", directory] => {
                let path = syscall::make_cstr(path(directory)?);
                let result = syscall::chdir(path.as_ptr());
                changed_cwd |= result >= 0 && directory.starts_with('/');
                result
            }
            ["unmount", target] => unmount(None, target)?,
            ["unmount", source, target] => unmount(Some(source), target)?,
            ["bind" | "mount", ..] => change_mount(&args, rpc)?,
            _ => return Err("invalid namespace directive"),
        };
        if debug && result < 0 {
            syscall::write_all(2, b"newns: ");
            syscall::write_all(2, line.as_bytes());
            syscall::write_all(2, b" failed\n");
        }
    }
    Ok(changed_cwd)
}

fn split_args(line: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut input = line.chars().peekable();
    while input.peek().is_some() {
        let mut word = String::new();
        let mut quoted = false;
        while let Some(character) = input.next() {
            match character {
                '\'' if quoted && input.next_if_eq(&'\'').is_some() => word.push('\''),
                '\'' => quoted = !quoted,
                '$' if !quoted => {
                    let mut name = String::new();
                    while let Some(character) = input.next_if(|character| !matches!(character, '/' | '.' | '!' | '\'' | '$' | ' ' | '\t')) {
                        name.push(character);
                        if name.len() > MAX_WORD_SIZE - 3 {
                            return Err("namespace variable name too long");
                        }
                    }
                    append_env(&mut word, &name)?;
                }
                ' ' | '\t' if !quoted => break,
                '\0' => return Err("NUL byte in namespace file"),
                _ => word.push(character),
            }
            if word.len() > MAX_WORD_SIZE {
                return Err("namespace argument too long");
            }
        }
        if quoted {
            return Err("unterminated quote in namespace file");
        }
        words.push(word);
        if words.len() > 15 {
            return Err("too many namespace arguments");
        }
        while input.next_if(|character| matches!(character, ' ' | '\t')).is_some() {}
    }
    Ok(words)
}

fn append_env(word: &mut String, name: &str) -> Result<(), &'static str> {
    if !name.is_empty() {
        let path = syscall::make_cstr(&format!("#e/{name}"));
        let fd = syscall::open(path.as_ptr(), syscall::OREAD | syscall::OCEXEC);
        if fd >= 0 {
            let mut data = [0; 256];
            let count = syscall::read(fd, data.as_mut_ptr(), data.len());
            syscall::close(fd);
            if count < 0 {
                return Err("cannot expand namespace variable");
            }
            let first = data[..count as usize].split(|byte| *byte == 0).next().unwrap_or_default();
            word.push_str(core::str::from_utf8(first).map_err(|_| "invalid namespace variable encoding")?);
        }
    }
    Ok(())
}

fn path(value: &str) -> Result<&str, &'static str> {
    if value.len() > MAX_WORD_SIZE || value.contains('\0') {
        return Err("invalid namespace path");
    }
    Ok(value)
}

fn unmount(source: Option<&str>, target: &str) -> Result<i64, &'static str> {
    let source = source.map(syscall::make_cstr);
    let target = syscall::make_cstr(target);
    Ok(syscall::unmount(source.as_ref().map_or(core::ptr::null(), |value| value.as_ptr()), target.as_ptr()))
}

fn change_mount(args: &[&str], rpc: i64) -> Result<i64, &'static str> {
    let mount = args[0] == "mount";
    let mut flags = 0;
    let mut position = 1;
    let mut authenticate = true;
    while let Some(option) = args.get(position).and_then(|word| word.strip_prefix('-')) {
        position += 1;
        if option == "-" {
            break;
        }
        for flag in option.bytes() {
            match flag {
                b'b' => flags |= 1,
                b'a' => flags |= 2,
                b'c' => flags |= 4,
                b'C' if mount => flags |= 8,
                b'n' if mount => authenticate = false,
                b'q' => {}
                _ => return Err("invalid bind or mount flag"),
            }
        }
    }
    let args = &args[position..];
    if flags & 3 == 3 || !(2..=if mount { 3 } else { 2 }).contains(&args.len()) {
        return Err("invalid bind or mount directive");
    }
    let source = syscall::make_cstr(args[0]);
    let target = syscall::make_cstr(args[1]);
    if !mount {
        return Ok(syscall::bind(source.as_ptr(), target.as_ptr(), flags));
    }
    let fd = syscall::open(source.as_ptr(), syscall::ORDWR | syscall::OCEXEC);
    if fd < 0 {
        return Ok(fd);
    }
    let spec = syscall::make_cstr(args.get(2).copied().unwrap_or(""));
    let auth = if authenticate { syscall::fauth(fd, spec.as_ptr()) } else { -1 };
    let result = if auth >= 0 && (rpc < 0 || namespace::proxy_mount_auth(auth, rpc, "").is_none()) {
        -1
    } else {
        syscall::mount(fd, auth.max(-1), target.as_ptr(), flags, spec.as_ptr())
    };
    if auth >= 0 {
        syscall::close(auth);
    }
    syscall::close(fd);
    Ok(result)
}
