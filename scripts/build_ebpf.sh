#!/bin/bash
set -e

# Build the eBPF program
# Using nightly for build-std=core
cargo +nightly build --manifest-path bot-analyzer-ebpf/Cargo.toml --target bpfel-unknown-none -Z build-std=core
