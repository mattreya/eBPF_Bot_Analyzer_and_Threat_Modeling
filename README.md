# eBPF Bot Analyzer and Threat Modeling

This repository is dedicated to the "Bot Behavioral Analysis" project, which serves as a crucial component for enhancing the detection capabilities of the `eBPF CPU Guardian`.

## Project Objective

The primary goal is to establish a controlled and isolated environment for executing and meticulously monitoring "captured bots" (e.g., OpenClaw, Moltbot). By capturing their precise system-level behaviors (syscalls, network activity, file I/O, process spawning) when they attempt to use CPU resources, we aim to build a robust database of behavioral signatures.

## Key Components

1.  **Isolated Execution Environment:**
    *   Bots are run within isolated Docker containers to prevent contamination and allow for safe observation.
2.  **Granular Behavioral Monitoring:**
    *   **eBPF:** Captures low-level system call activity, network interactions, file system operations, and process creation events.
3.  **Data Collection & Storage:**
    *   Collected behavioral data is stored in a SQLite database (`behavioral_data.db`).

## Getting Started

### Prerequisites

*   Rust nightly toolchain
*   `bpf-linker`: `cargo install bpf-linker`
*   `rust-src`: `rustup component add rust-src`
*   Docker (for running the isolated environment)

### Building the eBPF Programs

Use the provided script to build the eBPF programs:

```bash
chmod +x scripts/build_ebpf.sh
./scripts/build_ebpf.sh
```

### Building and Running the User-space Agent

The user-space agent must be run with root privileges to load eBPF programs.

```bash
cargo build
sudo ./target/debug/bot-analyzer
```

### Running the Isolated Environment

Build and run the Docker container for bot execution:

```bash
docker build -t bot-environment .
docker run -it --name isolated-bot bot-environment
```

## Database Schema

The collected data is stored in several tables in `behavioral_data.db`:
*   `exec_events`: Process execution (pid, ppid, comm, filename)
*   `open_events`: File open operations (pid, comm, filename, flags)
*   `connect_events`: Outgoing network connections (pid, comm, addr, port)
*   `bind_events`: Local port binding (pid, comm, addr, port)
*   `file_action_events`: File system actions like mkdir and unlink (pid, comm, filename, action)

## Testing

You can run the user-space agent tests with:

```bash
cargo test -p bot-analyzer
```
