#![no_std]
#![no_main]

extern crate alloc;

#[path = "ssh/agent.rs"]
mod agent;
#[path = "ssh/common.rs"]
mod common;
#[path = "ssh/client_config.rs"]
mod client_config;
#[path = "ssh/config.rs"]
mod config;
#[path = "ssh/keys.rs"]
mod keys;
#[path = "ssh/sftp.rs"]
mod sftp;
#[path = "ssh/sftp_client.rs"]
mod sftp_client;
#[path = "ssh/sftp_server.rs"]
mod sftp_server;
#[path = "ssh/tools.rs"]
mod tools;
#[path = "ssh/wire.rs"]
mod wire;

use alloc::vec::Vec;
use cmd::arg;

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    let command = arg(argc as usize, argv as _, 0).unwrap_or("ssh-tools");
    let name = command.rsplit('/').next().unwrap_or(command);
    common::main(name, || {
        let args: Vec<_> = (1..argc as usize)
            .filter_map(|i| arg(argc as usize, argv as _, i))
            .collect();
        match name {
            "ssh-keygen" => tools::keygen(&args),
            "scp" => tools::scp(&args),
            "sftp" => tools::sftp(&args),
            "sftp-server" => sftp_server::run(),
            "ssh-copy-id" => tools::copy_id(&args),
            "ssh-agent" => agent::run(&args),
            "ssh-add" => tools::add(&args),
            _ => Err("unknown SSH utility".into()),
        }
    })
}
