#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_task, bpf_probe_read_kernel, bpf_probe_read_user, bpf_probe_read_user_str_bytes},
    macros::{map, tracepoint},
    maps::PerfEventArray,
    programs::TracePointContext,
    EbpfContext,
};
use bot_analyzer_common::{BindEvent, ConnectEvent, ExecEvent, FileActionEvent, OpenEvent};

#[map]
static EXEC_EVENTS: PerfEventArray<ExecEvent> = PerfEventArray::new(0);

#[map]
static OPEN_EVENTS: PerfEventArray<OpenEvent> = PerfEventArray::new(0);

#[map]
static CONNECT_EVENTS: PerfEventArray<ConnectEvent> = PerfEventArray::new(0);

#[map]
static BIND_EVENTS: PerfEventArray<BindEvent> = PerfEventArray::new(0);

#[map]
static FILE_ACTION_EVENTS: PerfEventArray<FileActionEvent> = PerfEventArray::new(0);

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    match try_sched_process_exec(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sched_process_exec(ctx: TracePointContext) -> Result<u32, u32> {
    let mut event = ExecEvent {
        pid: ctx.tgid(),
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        filename: [0; 128],
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // filename is at offset 8 in sched_process_exec
    // It's a pointer to a string in kernel space (or sometimes a __data_loc)
    let filename_ptr: *const [u8; 128] = unsafe { ctx.read_at(8).map_err(|_| 1u32)? };
    event.filename = unsafe { bpf_probe_read_kernel(filename_ptr).map_err(|_| 1u32)? };

    EXEC_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    match try_sys_enter_openat(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sys_enter_openat(ctx: TracePointContext) -> Result<u32, u32> {
    let mut event = OpenEvent {
        pid: ctx.tgid(),
        comm: [0; 16],
        filename: [0; 128],
        flags: unsafe { ctx.read_at(32).unwrap_or(0) },
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // filename pointer is at offset 24 in sys_enter_openat
    let filename_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    unsafe {
        bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename).map_err(|_| 1u32)?;
    }

    OPEN_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

#[tracepoint]
pub fn sys_enter_connect(ctx: TracePointContext) -> u32 {
    match try_sys_enter_connect(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sys_enter_connect(ctx: TracePointContext) -> Result<u32, u32> {
    let mut event = ConnectEvent {
        pid: ctx.tgid(),
        comm: [0; 16],
        addr: [0; 4],
        port: 0,
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // uservaddr pointer is at offset 24 in sys_enter_connect
    let sockaddr_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };

    // Check for AF_INET (2)
    let sa_family: u16 = unsafe { bpf_probe_read_user(sockaddr_ptr as *const u16).map_err(|_| 1u32)? };
    if sa_family != 2 {
        return Ok(0);
    }

    // We assume IPv4 for now (struct sockaddr_in)
    // offset 2 is sin_port (2 bytes), offset 4 is sin_addr (4 bytes)
    unsafe {
        let addr_ptr: *const [u8; 4] = sockaddr_ptr.add(4) as *const [u8; 4];
        event.addr = bpf_probe_read_user(addr_ptr).map_err(|_| 1u32)?;

        let port_ptr: *const u16 = sockaddr_ptr.add(2) as *const u16;
        event.port = u16::from_be(bpf_probe_read_user(port_ptr).map_err(|_| 1u32)?);
    }

    CONNECT_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

#[tracepoint]
pub fn sys_enter_bind(ctx: TracePointContext) -> u32 {
    match try_sys_enter_bind(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sys_enter_bind(ctx: TracePointContext) -> Result<u32, u32> {
    let mut event = BindEvent {
        pid: ctx.tgid(),
        comm: [0; 16],
        addr: [0; 4],
        port: 0,
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // uservaddr pointer is at offset 24 in sys_enter_bind
    let sockaddr_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };

    // Check for AF_INET (2)
    let sa_family: u16 = unsafe { bpf_probe_read_user(sockaddr_ptr as *const u16).map_err(|_| 1u32)? };
    if sa_family != 2 {
        return Ok(0);
    }

    // We assume IPv4 for now (struct sockaddr_in)
    // offset 2 is sin_port (2 bytes), offset 4 is sin_addr (4 bytes)
    unsafe {
        let addr_ptr: *const [u8; 4] = sockaddr_ptr.add(4) as *const [u8; 4];
        event.addr = bpf_probe_read_user(addr_ptr).map_err(|_| 1u32)?;

        let port_ptr: *const u16 = sockaddr_ptr.add(2) as *const u16;
        event.port = u16::from_be(bpf_probe_read_user(port_ptr).map_err(|_| 1u32)?);
    }

    BIND_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

#[tracepoint]
pub fn sys_enter_mkdirat(ctx: TracePointContext) -> u32 {
    match try_sys_enter_mkdirat(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sys_enter_mkdirat(ctx: TracePointContext) -> Result<u32, u32> {
    let mut event = FileActionEvent {
        pid: ctx.tgid(),
        comm: [0; 16],
        filename: [0; 128],
        action: 1, // mkdir
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // pathname pointer is at offset 24 in sys_enter_mkdirat
    let filename_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    unsafe {
        bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename).map_err(|_| 1u32)?;
    }

    FILE_ACTION_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

#[tracepoint]
pub fn sys_enter_unlinkat(ctx: TracePointContext) -> u32 {
    match try_sys_enter_unlinkat(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sys_enter_unlinkat(ctx: TracePointContext) -> Result<u32, u32> {
    let mut event = FileActionEvent {
        pid: ctx.tgid(),
        comm: [0; 16],
        filename: [0; 128],
        action: 2, // unlink
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // pathname pointer is at offset 24 in sys_enter_unlinkat
    let filename_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    unsafe {
        bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename).map_err(|_| 1u32)?;
    }

    FILE_ACTION_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

fn get_ppid() -> Option<u32> {
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
        return None;
    }

    // This is very kernel version dependent and fragile without BTF.
    // Typically in task_struct:
    // real_parent is at some offset.
    // For common kernels (like Ubuntu 24.04), we might need to guess or use BTF.
    // Since we don't have BTF here easily, we'll try a common offset or just return 0 for now
    // but with a better structure.

    // In many recent kernels, real_parent is at offset ~1200-1500.
    // Without BTF, this is dangerous.
    // Let's just return 0 for now to avoid crashing, but the structure is there.
    Some(0)
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
