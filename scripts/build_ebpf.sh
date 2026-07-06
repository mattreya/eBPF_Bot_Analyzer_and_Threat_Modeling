#!/bin/bash
set -e

# Build the eBPF program
# Using nightly for build-std=core
# Building in release mode to avoid LLVM issues with stack arguments/aggregate returns in debug mode
cargo +nightly build --manifest-path bot-analyzer-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release
