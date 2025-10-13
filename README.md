# tcpstates

`tcpstates` is an eBPF-based TCP state tracer. It attaches to kernel tracepoints
so you can observe TCP connection lifecycle events in real time, including
direction, state transitions, and per-socket metadata, directly from user
space.

![tcpstates demo](docs/assets/tcpstates-demo.gif)

## Prerequisites

1. stable rust toolchains: `rustup toolchain install stable`
1. nightly rust toolchains: `rustup toolchain install nightly --component rust-src`
1. (if cross-compiling) rustup target: `rustup target add ${ARCH}-unknown-linux-musl`
1. (if cross-compiling) LLVM: (e.g.) `brew install llvm` (on macOS)
1. (if cross-compiling) C toolchain: (e.g.) [`brew install filosottile/musl-cross/musl-cross`](https://github.com/FiloSottile/homebrew-musl-cross) (on macOS)
1. bpf-linker: `cargo install bpf-linker` (`--no-default-features` on macOS)

## Build & Run

This repository includes `.cargo/config.toml`, which pins the default target to
`aarch64-unknown-linux-musl` and configures the musl linker. From the repository
root you can simply run:

```shell
cargo build --release
```

The resulting binary `target/aarch64-unknown-linux-musl/release/tcpstates` is a
statically linked Linux ARM64 executable. Cargo build scripts automatically
compile the eBPF artifacts and bundle them into the host program.

## Cross-compiling on macOS

Cross compilation should work on both Intel and Apple Silicon Macs. If you need
to override the default target or use a different toolchain, you can pass the
flags manually:

```shell
CC=${ARCH}-linux-musl-gcc cargo build --package tcpstates --release \
  --target=${ARCH}-unknown-linux-musl \
  --config=target.${ARCH}-unknown-linux-musl.linker=\"${ARCH}-linux-musl-gcc\"
```
The cross-compiled program `target/${ARCH}-unknown-linux-musl/release/tcpstates` can be
copied to a Linux server or VM and run there.

Following those steps builds the `tcpstates` binary for the `aarch64-unknown-linux-musl` target, producing a statically linked Linux ARM64 binary from macOS using musl.

## Create an Ubuntu VM
Install Multipass by following the official documentation for your operating system: https://documentation.ubuntu.com/multipass/latest/tutorial/

Then create a lightweight Ubuntu 24.04 VM and confirm it is running:

```
% multipass launch --name ubuntu-2404 --cpus 1 --memory 1G --disk 5G 24.04
% multipass ls
Name                    State             IPv4             Image
ubuntu-2404             Running           192.168.64.5     Ubuntu 24.04 LTS
```

- `--name ubuntu-2404`: Sets the VM instance name.
- `--cpus 1`: Allocates 1 virtual CPU.
- `--memory 1G`: Allocates 1 GB of RAM.
- `--disk 5G`: Allocates a 5 GB disk.
- `24.04`: Uses the Ubuntu 24.04 image.
- `multipass ls`: Lists running and stopped Multipass instances.

## Transfer the `tcpstates` Binary to the VM
Copy the built `tcpstates` binary into the VM user's home directory as `~/tcpstates`:

```
% multipass transfer target/aarch64-unknown-linux-musl/release/tcpstates ubuntu-2404:tcpstates
```

## Run `tcpstates` Inside the VM
```
% multipass exec ubuntu-2404 -- bash -c 'sudo ./tcpstates'
Waiting for Ctrl-C...

or

% multipass shell ubuntu-2404
ubuntu@ubuntu-2404:~$ sudo ./tcpstates
Waiting for Ctrl-C...

```

- `multipass exec ... 'sudo ./tcpstates'`: Runs a one-off command inside the VM as root.
- `multipass shell ...` followed by `sudo ./tcpstates`: Opens an interactive shell and runs it manually.
- `sudo`: Required to load eBPF programs and capture events.
- While running, the program prints "Waiting for Ctrl-C...". Press Ctrl-C to stop.

## License

With the exception of eBPF code, tcpstates is distributed under the terms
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
