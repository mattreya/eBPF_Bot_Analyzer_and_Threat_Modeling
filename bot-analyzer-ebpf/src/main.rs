#![no_std]
#![no_main]

use aya_ebpf::{
    cty::c_long,
    helpers::{bpf_get_current_comm, bpf_get_current_task, bpf_probe_read_kernel, bpf_probe_read_user, bpf_probe_read_user_str_bytes},
    macros::{map, tracepoint},
    maps::PerfEventArray,
    programs::TracePointContext,
    EbpfContext,
};
use bot_analyzer_common::{ConnectEvent, ExecEvent, OpenEvent, FileActionEvent, FILE_ACTION_MKDIR, FILE_ACTION_UNLINK};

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
    // In modern kernels, this is a __data_loc (u32: length at high 16 bits, offset at low 16 bits)
    let data_loc: u32 = unsafe { ctx.read_at(8).map_err(|_| 1u32)? };
    let offset = (data_loc & 0xFFFF) as usize;
    let filename_ptr: *const u8 = unsafe { (ctx.as_ptr() as *const u8).add(offset) };

    unsafe {
        bpf_probe_read_kernel_str_bytes(filename_ptr, &mut event.filename).map_err(|_| 1u32)?;
    }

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
        ppid: get_ppid().unwrap_or(0),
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
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        addr: [0; 4],
        port: 0,
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // uservaddr pointer is at offset 24 in sys_enter_connect
    let sockaddr_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };

    // We assume IPv4 for now (struct sockaddr_in)
    // offset 0 is sa_family (u16)
    // offset 2 is sin_port (u16)
    // offset 4 is sin_addr (u32)
    unsafe {
        let family: u16 = bpf_probe_read_user(sockaddr_ptr as *const u16).map_err(|_| 1u32)?;
        if family != 2 { // AF_INET
            return Ok(0);
        }

        let addr_ptr: *const [u8; 4] = sockaddr_ptr.add(4) as *const [u8; 4];
        event.addr = bpf_probe_read_user(addr_ptr).map_err(|_| 1u32)?;

        let port_ptr: *const u16 = sockaddr_ptr.add(2) as *const u16;
        event.port = u16::from_be(bpf_probe_read_user(port_ptr).map_err(|_| 1u32)?);
    }

    CONNECT_EVENTS.output(&ctx, &event, 0);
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
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        filename: [0; 128],
        action_type: FILE_ACTION_MKDIR,
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // pathname pointer is at offset 24 in sys_enter_mkdirat
    let pathname_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    unsafe {
        bpf_probe_read_user_str_bytes(pathname_ptr, &mut event.filename).map_err(|_| 1u32)?;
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
        ppid: get_ppid().unwrap_or(0),
        comm: [0; 16],
        filename: [0; 128],
        action_type: FILE_ACTION_UNLINK,
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // pathname pointer is at offset 24 in sys_enter_unlinkat
    let pathname_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    unsafe {
        bpf_probe_read_user_str_bytes(pathname_ptr, &mut event.filename).map_err(|_| 1u32)?;
    }

    FILE_ACTION_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

/// Helper to get the parent PID (PPID) of the current task.
///
/// WARNING: This function uses hardcoded offsets for `task_struct` which are
/// specific to Ubuntu 24.04 (Kernel 6.8.0). This is fragile and should be replaced
/// with BPF CO-RE (Compile Once - Run Everywhere) in a production environment.
///
/// Offsets:
/// - `real_parent`: 1216
/// - `tgid`: 1112 (within `task_struct`)
#[inline(always)]
fn get_ppid() -> Option<u32> {
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
        return None;
    }

    unsafe {
        let parent_ptr: *const usize = (task + 1216) as *const usize;
        let parent_task: usize = bpf_probe_read_kernel(parent_ptr).ok()?;

        let ppid_ptr: *const u32 = (parent_task + 1112) as *const u32;
        bpf_probe_read_kernel(ppid_ptr).ok()
    }
}

#[inline(always)]
unsafe fn bpf_probe_read_kernel_str_bytes(src: *const u8, dest: &mut [u8]) -> Result<(), c_long> {
    match aya_ebpf::helpers::bpf_probe_read_kernel_str_bytes(src, dest) {
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
