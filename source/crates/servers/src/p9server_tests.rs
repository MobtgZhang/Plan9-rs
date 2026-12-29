use super::*;

fn exchange(connection: &mut P9Connection, request: P9Msg) -> P9Msg {
    let codec = P9Codec::new();
    let bytes = connection.handle_data(&codec.encode(&request).unwrap()).unwrap();
    codec.decode(&bytes).unwrap()
}

fn attach(connection: &mut P9Connection) {
    assert_eq!(
        exchange(connection, P9Msg::TVersion { tag: u16::MAX, msize: 512, version: "9P2000.u".into() }),
        P9Msg::RVersion { tag: u16::MAX, msize: 512, version: "9P2000".into() },
    );
    assert!(matches!(exchange(connection, P9Msg::TAttach {
        tag: 1, fid: 40000, afid: u32::MAX, uname: "none".into(), aname: "".into(),
    }), P9Msg::RAttach { qid, .. } if qid.is_dir()));
}

fn walk(connection: &mut P9Connection, new_fid: u32, names: &[&str]) -> P9Msg {
    exchange(connection, P9Msg::TWalk {
        tag: 2, fid: 40000, new_fid, names: names.iter().map(|name| (*name).into()).collect(),
    })
}

#[test]
fn file_lifecycle_over_wire() {
    let mut connection = P9Connection::new(8192);
    attach(&mut connection);
    assert_eq!(walk(&mut connection, 2, &[]), P9Msg::RWalk { tag: 2, qids: vec![] });
    let create = exchange(&mut connection, P9Msg::TCreate {
        tag: 3, fid: 2, name: "note".into(), mode: 2, perm: 0o660,
    });
    let P9Msg::RCreate { qid, iounit: 488, .. } = create else { panic!("{create:?}") };
    assert!(matches!(exchange(&mut connection, P9Msg::TWrite {
        tag: 4, fid: 2, offset: 2, data: b"abc".to_vec(),
    }), P9Msg::RWrite { tag: 4, count: 3 }));
    assert_eq!(exchange(&mut connection, P9Msg::TRead { tag: 5, fid: 2, offset: 0, count: 5 }),
        P9Msg::RRead { tag: 5, data: b"\0\0abc".to_vec() });
    let P9Msg::RStat { stat, .. } = exchange(&mut connection, P9Msg::TStat { tag: 6, fid: 2 }) else {
        panic!("missing stat response");
    };
    assert_eq!(stat.length, 5);
    assert_eq!(stat.qid.path, qid.path);
    assert_ne!(stat.qid.vers, qid.vers);

    let update = Stat {
        kind: u16::MAX, dev: u32::MAX, qid: Qid::new(u64::MAX, u32::MAX, u8::MAX),
        mode: u32::MAX, atime: u32::MAX, mtime: u32::MAX, length: 3,
        name: "renamed".into(), ..Stat::default()
    };
    assert_eq!(exchange(&mut connection, P9Msg::TWStat { tag: 7, fid: 2, stat: update }),
        P9Msg::RWStat { tag: 7 });
    assert!(matches!(walk(&mut connection, 3, &["note"]), P9Msg::RError { tag: 2, .. }));
    assert!(matches!(walk(&mut connection, 3, &["renamed", "missing"]), P9Msg::RWalk { qids, .. } if qids.len() == 1));
    assert!(matches!(walk(&mut connection, 3, &["renamed"]), P9Msg::RWalk { qids, .. } if qids.len() == 1));
    assert_eq!(exchange(&mut connection, P9Msg::TRemove { tag: 8, fid: 3 }), P9Msg::RRemove { tag: 8 });
    assert!(matches!(exchange(&mut connection, P9Msg::TStat { tag: 9, fid: 3 }), P9Msg::RError { tag: 9, .. }));
    assert_eq!(exchange(&mut connection, P9Msg::TRead { tag: 10, fid: 2, offset: 0, count: 10 }),
        P9Msg::RRead { tag: 10, data: b"\0\0a".to_vec() });
}

#[test]
fn directory_stat_wire_layout_and_remove_on_close() {
    let mut connection = P9Connection::new(8192);
    attach(&mut connection);
    walk(&mut connection, 2, &[]);
    walk(&mut connection, 3, &[]);
    exchange(&mut connection, P9Msg::TCreate {
        tag: 3, fid: 2, name: "temp".into(), mode: u32::from(ORCLOSE), perm: 0o600,
    });
    exchange(&mut connection, P9Msg::TOpen { tag: 4, fid: 3, mode: 0 });
    let P9Msg::RRead { data, .. } = exchange(&mut connection, P9Msg::TRead {
        tag: 5, fid: 3, offset: 0, count: 512,
    }) else { panic!("expected directory read") };
    assert_eq!(usize::from(u16::from_le_bytes([data[0], data[1]])) + 2, data.len());
    assert_eq!(&data[41..47], b"\x04\0temp");
    assert!(matches!(exchange(&mut connection, P9Msg::TRead {
        tag: 6, fid: 3, offset: 1, count: 512,
    }), P9Msg::RError { tag: 6, .. }));
    assert_eq!(exchange(&mut connection, P9Msg::TClunk { tag: 7, fid: 2 }), P9Msg::RClunk { tag: 7 });
    assert!(matches!(walk(&mut connection, 4, &["temp"]), P9Msg::RError { tag: 2, .. }));
}

#[test]
fn private_transport_keeps_the_service_identity_across_attaches() {
    let tree = Tree::new("service", "service", 0o755, None);
    tree.create(&tree.root(), "owned", "service", 0o600).unwrap();
    tree.create(&tree.root(), "administrator", "root", 0o600).unwrap();
    let config = P9ServerConfig { default_user: "service".into(), fixed_user: true,
        ..P9ServerConfig::default() };
    for _ in 0..2 {
        let server = P9ServerImpl::with_tree(config.clone(), tree.clone());
        let mut connection = P9Connection::with_server(server);
        assert!(matches!(exchange(&mut connection, P9Msg::TVersion {
            tag: u16::MAX, msize: 512, version: "9P2000".into(),
        }), P9Msg::RVersion { .. }));
        for (index, user) in ["glenda", "service", "root", ""].into_iter().enumerate() {
            let root = 3 * index as u32 + 1;
            assert!(matches!(exchange(&mut connection, P9Msg::TAttach {
                tag: 1, fid: root, afid: u32::MAX, uname: user.into(), aname: "".into(),
            }), P9Msg::RAttach { .. }));
            for (name, fid) in [("owned", root + 1), ("administrator", root + 2)] {
                assert!(matches!(exchange(&mut connection, P9Msg::TWalk {
                    tag: 2, fid: root, new_fid: fid, names: vec![name.into()],
                }), P9Msg::RWalk { qids, .. } if qids.len() == 1));
                let response = exchange(&mut connection, P9Msg::TOpen { tag: 3, fid, mode: 2 });
                if name == "owned" {
                    assert!(matches!(response, P9Msg::ROpen { .. }));
                } else {
                    assert!(matches!(response, P9Msg::RError { ename, .. } if ename == "permission denied"));
                }
            }
        }
    }
}

struct ShortTransport {
    input: Vec<u8>,
    read_offset: usize,
    output: Vec<u8>,
}

impl P9Transport for ShortTransport {
    fn read(&mut self, output: &mut [u8]) -> Result<usize, ServerError> {
        let count = output.len().min(2).min(self.input.len() - self.read_offset);
        output[..count].copy_from_slice(&self.input[self.read_offset..self.read_offset + count]);
        self.read_offset += count;
        Ok(count)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<usize, ServerError> {
        let count = bytes.len().min(3);
        self.output.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
}

#[test]
fn stream_keeps_framing_after_request_error() {
    let codec = P9Codec::new();
    let mut transport = ShortTransport { input: Vec::new(), read_offset: 0, output: Vec::new() };
    for request in [
        P9Msg::TVersion { tag: u16::MAX, msize: 512, version: "9P2000".into() },
        P9Msg::TStat { tag: 10, fid: 42 },
        P9Msg::TFlush { tag: 11, oldtag: 10 },
    ] {
        transport.input.extend(codec.encode(&request).unwrap());
    }
    run_server(&mut transport, 8192).unwrap();
    let mut bytes = transport.output.as_slice();
    for expected in [u16::MAX, 10, 11] {
        let frame_size = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let reply = codec.decode(&bytes[..frame_size]).unwrap();
        let tag = match reply {
            P9Msg::RVersion { tag, .. } if expected == u16::MAX => tag,
            P9Msg::RError { tag, ename } if expected == 10 && ename == "unknown fid" => tag,
            P9Msg::RFlush { tag } if expected == 11 => tag,
            _ => panic!("unexpected reply {reply:?}"),
        };
        assert_eq!(tag, expected);
        bytes = &bytes[frame_size..];
    }
    assert!(bytes.is_empty());
}
