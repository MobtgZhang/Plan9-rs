# openssh-rust/openssh

Source version 0.11.6 at commit `17afe72ff6166dc4547544dbd8fd18b5c978b5d1`.
Copyright (c) 2020 Jon Gjengset. Licensed under MIT OR Apache-2.0.
[Upstream source](https://github.com/openssh-rust/openssh/tree/17afe72ff6166dc4547544dbd8fd18b5c978b5d1)
· [MIT](LICENSE-MIT) · [Apache-2.0](LICENSE-APACHE)

`builder.rs` adapts the connection options and destination handling in upstream
`src/builder.rs`. It uses `alloc`, adds bracketed IPv6 handling and hands the
resolved options to Sunset over Plan 9's `/net`. The client checks host keys
against its configured trust file before authentication.
