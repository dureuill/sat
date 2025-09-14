# sat

-- **s**imple **a**llocation **t**racker

`sat` is an `eBPF`-powered program meant for me to toy with the technology.

> [!NOTE]
> As `sat` is a learning project, it is not meant for production use.
> It is also not representative of production code in terms of quality: it could use tests, error handling and some refactoring.

Given a path to a Rust-compiled executable and optionally a PID, `sat` does roughly the following:

1. Load an eBPF program that tracks calls to [Rust allocation primitives](https://github.com/rust-lang/rust/blob/79335f1ac4f6bc72795d4ac84764aa185648b5f2/library/alloc/src/alloc.rs#L22-L42), such as `__rust_alloc`, collect stack traces, and send them as events to the trace collector residing in user-space.
2. Attach the eBPF program as uprobes to `__rust_alloc` and friends, together with an eBPF cookie that allows detecting if the probe was triggered by an allocation, reallocation or deallocation.
3. Collect the events sent from the probes in user space, rebuilding stack traces by looking for symbols in the target executable

## Typical output

```
[INFO  sat] Attached alloc probes
[INFO  sat] Attached dealloc probes
[INFO  sat] Attached realloc probes
Waiting for Ctrl-C...
[INFO  sat] [cpu=5, seq=0]alloc(size=0x100, align=128) on stack=643 in process=675940
[INFO  sat] ip=0x73a990+0x0 __rust_alloc
[INFO  sat] ip=0x5a52530+0x4e tokio::runtime::io::registration_set::RegistrationSet::allocate
[INFO  sat] ip=0x5a0b9f0+0xb2 tokio::runtime::io::driver::Handle::add_source
[INFO  sat] ip=0x5b5c4f4+0x29eb93b544d7 _fini
[INFO  sat] ip=0x5b5c4f4+0x29eb93bd8518 _fini
[INFO  sat] [cpu=5, seq=1]alloc(size=0x100, align=128) on stack=643 in process=675940
[INFO  sat] [cpu=0, seq=0]alloc(size=0x74, align=16) on stack=114 in process=675940
[INFO  sat] ip=0x73a990+0x0 __rust_alloc
[INFO  sat] ip=0x5a52530+0x4e tokio::runtime::io::registration_set::RegistrationSet::allocate
[INFO  sat] ip=0x5a0b9f0+0xb2 tokio::runtime::io::driver::Handle::add_source
[INFO  sat] ip=0x5b5c4f4+0x29eb93b544d7 _fini
[INFO  sat] ip=0x5b5c4f4+0x29eb93bd8518 _fini
^CExiting...
[INFO  sat] Deregistering alloc probes...
[INFO  sat] Deregistering dealloc probes...
[INFO  sat] Deregistering realloc probes...
```

### What's with all the `_fini`?

`sat` currently only looks for symbols in the target executable code, not in dynamic libraries used by the program.
To do so, `sat` needs two bits of information:

1. The *base address* of the binary, found by reading the memory mappings of the process.
2. The symbols for the binary, found by opening the binary file and looking for symbols inside.

This could be extended to dynamic libraries, by finding their base addresses in the memory mappings of the process, and symbol sources for them.
Depending on the Linux system configuration and the library,
finding the symbols might require the use of a [symbol server](https://wiki.archlinux.org/title/Debuginfod).

`_fini` is the last symbol of the binary, and so any address outside the range of the binary is mistakenly attributed to `_fini`.

## Prerequisites

1. stable rust toolchains: `rustup toolchain install stable`
1. nightly rust toolchains: `rustup toolchain install nightly --component rust-src`
1. bpf-linker: `cargo install bpf-linker` (`--no-default-features` on macOS)

## Build & Run

Use `cargo build`, `cargo check`, etc. as normal. Run your program with:

```shell
cargo run --release --config 'target."cfg(all())".runner="sudo -E"'
```

Cargo build scripts are used to automatically build the eBPF correctly and include it in the
program.

## License

With the exception of eBPF code, sat is distributed under the terms
of either the [MIT license] or the [Apache License] (version 2.0), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

### eBPF

All eBPF code is distributed under either the terms of the
[GNU General Public License, Version 2] or the [MIT license], at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the GPL-2 license, shall be
dual licensed as above, without any additional terms or conditions.

[Apache license]: LICENSE-APACHE
[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
