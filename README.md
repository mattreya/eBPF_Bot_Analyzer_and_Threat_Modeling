# eBPF Bot Analyzer and Threat Modeling

This repository is dedicated to the "Bot Behavioral Analysis" project, which serves as a crucial component for enhancing the detection capabilities of the `eBPF CPU Guardian`.

## Project Objective

The primary goal is to establish a controlled and isolated environment for executing and meticulously monitoring "captured bots" (e.g., OpenClaw, Moltbot). By capturing their precise system-level behaviors (syscalls, network activity, file I/O, process spawning) when they attempt to use CPU resources, we aim to build a robust database of behavioral signatures.

## How it Integrates with eBPF CPU Guardian

The behavioral patterns and signatures documented within this project will directly inform and refine the detection rules implemented in the `eBPF CPU Guardian`'s user-space Rust controller. This data-driven approach will lead to more accurate bot identification and fewer false positives.

## Key Components & Workflow

1.  **Isolated Execution Environment:**
    *   Bots will be run within isolated environments (e.g., Docker containers or Virtual Machines) to prevent contamination and allow for safe observation.
2.  **Granular Behavioral Monitoring:**
    *   **eBPF:** Will be utilized to capture low-level system call activity, network interactions, file system operations, and process creation events.
    *   **Complementary Tools:** `strace`, `lsof`, `tcpdump` may be used for deeper, more specific analysis where appropriate.
3.  **Data Collection & Storage:**
    *   Collected behavioral data (syscalls with arguments, network connections, file access patterns, CPU usage) will be stored in a dedicated database.
    *   Derived behavioral signatures will also be stored, forming a "threat intelligence" repository.
4.  **Behavioral Pattern Extraction:**
    *   Analysis tools will be developed to process the raw behavioral data and extract actionable patterns and fingerprints characteristic of specific bot behaviors.

## Initial Technical Choices

*   **Isolated Environment:** Starting with **Docker containers** for ease of setup and iteration, with an option to move to **Virtual Machines (QEMU/KVM)** for stronger isolation if needed for hostile executables.
*   **Monitoring:** **eBPF** for low-overhead, kernel-level observation of:
    *   Process execution (`execve`)
    *   File access (`openat`, `mkdirat`, `unlinkat`)
    *   Network connectivity (`connect`)
*   **Database:** **SQLite** for storing captured behavioral data.
*   **Development Language:** **Rust** for eBPF collection and user-space analysis tools.

## Getting Started

### Prerequisites

*   Rust (Nightly toolchain required for eBPF compilation)
*   `bpf-linker` (`cargo install bpf-linker`)
*   `rust-src` component (`rustup component add rust-src --toolchain nightly`)

### Building

To build the eBPF programs:
```bash
./scripts/build_ebpf.sh
```

To build and test the user-space analyzer:
```bash
cargo test -p bot-analyzer
```

## Next Steps

1.  Enhance behavioral pattern extraction logic.
2.  Expand monitoring to include more syscalls (e.g., `bind`, `chmod`, `ptrace`).
3.  Integrate with `eBPF CPU Guardian` for real-time threat detection.
4.  Begin analyzing initial captured bot behaviors.
