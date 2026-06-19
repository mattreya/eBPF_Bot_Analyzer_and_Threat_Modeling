#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_task, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
        bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::PerfEventArray,
    programs::TracePointContext,
    EbpfContext,
};
use bot_analyzer_common::{
    ConnectEvent, ExecEvent, FileActionEvent, OpenEvent, FILE_ACTION_MKDIR, FILE_ACTION_UNLINK,
};

#[map]
static EXEC_EVENTS: PerfEventArray<ExecEvent> = PerfEventArray::new(0);

#[map]
static OPEN_EVENTS: PerfEventArray<OpenEvent> = PerfEventArray::new(0);

#[map]
static CONNECT_EVENTS: PerfEventArray<ConnectEvent> = PerfEventArray::new(0);

#[map]
static FILE_ACTION_EVENTS: PerfEventArray<FileActionEvent> = PerfEventArray::new(0);

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    let mut event = ExecEvent {
        pid: ctx.tgid(),
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        filename: [0; 128],
    };

    if let Ok(comm) = bpf_get_current_comm() {
        event.comm = comm;
    }

    // filename is at offset 8 in sched_process_exec as __data_loc
    if let Ok(data_loc) = unsafe { ctx.read_at::<u32>(8) } {
        let offset = (data_loc & 0xFFFF) as usize;
        unsafe {
            let _ = bpf_probe_read_kernel_str_bytes(ctx.as_ptr().add(offset) as *const u8, &mut event.filename);
        }
    }

    EXEC_EVENTS.output(&ctx, &event, 0);
    0
}

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    let mut event = OpenEvent {
        pid: ctx.tgid(),
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        filename: [0; 128],
        flags: unsafe { ctx.read_at(32).unwrap_or(0) },
        _padding: 0,
    };

    if let Ok(comm) = bpf_get_current_comm() {
        event.comm = comm;
    }

    // filename pointer is at offset 24 in sys_enter_openat
    if let Ok(filename_ptr) = unsafe { ctx.read_at::<*const u8>(24) } {
        unsafe {
            let _ = bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename);
        }
    }

    OPEN_EVENTS.output(&ctx, &event, 0);
    0
}

#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    let mut event = ConnectEvent {
        pid: ctx.tgid(),
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        addr: [0; 4],
        port: 0,
        _padding: 0,
    };

    if let Ok(comm) = bpf_get_current_comm() {
        event.comm = comm;
    }

    // uservaddr pointer is at offset 24 in sys_enter_connect
    if let Ok(sockaddr_ptr) = unsafe { ctx.read_at::<*const u8>(24) } {
        // We assume IPv4 for now (struct sockaddr_in)
        // offset 2 is sin_port (2 bytes), offset 4 is sin_addr (4 bytes)
        unsafe {
            if let Ok(addr) = bpf_probe_read_user(sockaddr_ptr.add(4) as *const [u8; 4]) {
                event.addr = addr;
            }

            if let Ok(port) = bpf_probe_read_user(sockaddr_ptr.add(2) as *const u16) {
                event.port = u16::from_be(port);
            }
        }
    }

    CONNECT_EVENTS.output(&ctx, &event, 0);
    0
}

#[tracepoint]
pub fn sys_enter_mkdirat(ctx: TracePointContext) -> u32 {
    let mut event = FileActionEvent {
        pid: ctx.tgid(),
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        filename: [0; 128],
        action_type: FILE_ACTION_MKDIR,
        _padding: 0,
    };

    if let Ok(comm) = bpf_get_current_comm() {
        event.comm = comm;
    }

    // pathname is at offset 24 for both mkdirat and unlinkat
    if let Ok(filename_ptr) = unsafe { ctx.read_at::<*const u8>(24) } {
        unsafe {
            let _ = bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename);
        }
    }

    FILE_ACTION_EVENTS.output(&ctx, &event, 0);
    0
}

#[tracepoint]
pub fn sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    let mut event = FileActionEvent {
        pid: ctx.tgid(),
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        filename: [0; 128],
        action_type: FILE_ACTION_UNLINK,
        _padding: 0,
    };

    if let Ok(comm) = bpf_get_current_comm() {
        event.comm = comm;
    }

    // pathname is at offset 24 for both mkdirat and unlinkat
    if let Ok(filename_ptr) = unsafe { ctx.read_at::<*const u8>(24) } {
        unsafe {
            let _ = bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename);
        }
    }

    FILE_ACTION_EVENTS.output(&ctx, &event, 0);
    0
}

fn get_ppid() -> Option<u32> {
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
        return None;
    }

    // Hardcoded offsets for Ubuntu 24.04 (Kernel 6.8.0)
    // real_parent: 1216, tgid: 1112
    unsafe {
        let parent_ptr = (task as *const u8).add(1216) as *const *const u8;
        let parent_task = bpf_probe_read_kernel(parent_ptr).ok()?;
        let ppid_ptr = (parent_task as *const u8).add(1112) as *const u32;
        Some(bpf_probe_read_kernel(ppid_ptr).unwrap_or(0))
    }
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
