#!/bin/bash
set -e

# Build the eBPF program
# Using nightly for build-std=core
# Release mode is recommended to avoid stack size issues and linker errors with aya-log
cargo +nightly build --manifest-path bot-analyzer-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release
