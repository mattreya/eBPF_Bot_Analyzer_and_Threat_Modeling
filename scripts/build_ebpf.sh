#!/bin/bash
set -e

# Build the eBPF program
# Using nightly for build-std=core
# Building in release mode to avoid stack issues with core::fmt in debug builds
cargo +nightly build --manifest-path bot-analyzer-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core --release
