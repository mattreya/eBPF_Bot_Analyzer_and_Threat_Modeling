#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_task, bpf_probe_read_kernel, bpf_probe_read_user,
        bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{PerCpuArray, PerfEventArray},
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

#[map]
static EXEC_BUF: PerCpuArray<ExecEvent> = PerCpuArray::with_max_entries(1, 0);

#[map]
static OPEN_BUF: PerCpuArray<OpenEvent> = PerCpuArray::with_max_entries(1, 0);

#[map]
static CONNECT_BUF: PerCpuArray<ConnectEvent> = PerCpuArray::with_max_entries(1, 0);

#[map]
static FILE_ACTION_BUF: PerCpuArray<FileActionEvent> = PerCpuArray::with_max_entries(1, 0);

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    match try_sched_process_exec(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sched_process_exec(ctx: TracePointContext) -> Result<u32, u32> {
    let event = EXEC_BUF.get_ptr_mut(0).ok_or(1u32)?;
    let event = unsafe { &mut *event };

    event.pid = ctx.tgid();
    event.ppid = get_ppid(&ctx).unwrap_or(0);
    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // In sched_process_exec, the filename is represented as a __data_loc descriptor at offset 8.
    // It's an u32 where the lower 16 bits are the offset from the start of the tracepoint data.
    let data_loc: u32 = unsafe { ctx.read_at(8).map_err(|_| 1u32)? };
    let offset = (data_loc & 0xFFFF) as usize;
    let filename_ptr = unsafe { (ctx.as_ptr() as *const u8).add(offset) };

    unsafe {
        event.filename = bpf_probe_read_kernel(filename_ptr as *const [u8; 128]).map_err(|_| 1u32)?;
    }

    EXEC_EVENTS.output(&ctx, event, 0);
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
    let event = OPEN_BUF.get_ptr_mut(0).ok_or(1u32)?;
    let event = unsafe { &mut *event };

    event.pid = ctx.tgid();
    event.ppid = get_ppid(&ctx).unwrap_or(0);
    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;
    event.flags = unsafe { ctx.read_at(32).unwrap_or(0) };

    // filename pointer is at offset 24 in sys_enter_openat
    let filename_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    unsafe {
        bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename).map_err(|_| 1u32)?;
    }

    OPEN_EVENTS.output(&ctx, event, 0);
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
    let event = CONNECT_BUF.get_ptr_mut(0).ok_or(1u32)?;
    let event = unsafe { &mut *event };

    event.pid = ctx.tgid();
    event.ppid = get_ppid(&ctx).unwrap_or(0);
    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // uservaddr pointer is at offset 24 in sys_enter_connect
    let sockaddr_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };

    // We assume IPv4 for now (struct sockaddr_in)
    // offset 2 is sin_port (2 bytes), offset 4 is sin_addr (4 bytes)
    unsafe {
        let addr_ptr: *const [u8; 4] = sockaddr_ptr.add(4) as *const [u8; 4];
        event.addr = bpf_probe_read_user(addr_ptr).map_err(|_| 1u32)?;

        let port_ptr: *const u16 = sockaddr_ptr.add(2) as *const u16;
        event.port = u16::from_be(bpf_probe_read_user(port_ptr).map_err(|_| 1u32)?);
    }

    CONNECT_EVENTS.output(&ctx, event, 0);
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
    let event = FILE_ACTION_BUF.get_ptr_mut(0).ok_or(1u32)?;
    let event = unsafe { &mut *event };

    event.pid = ctx.tgid();
    event.ppid = get_ppid(&ctx).unwrap_or(0);
    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;
    event.action_type = FILE_ACTION_MKDIR;

    // pathname pointer is at offset 24 in sys_enter_mkdirat
    let filename_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    unsafe {
        bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename).map_err(|_| 1u32)?;
    }

    FILE_ACTION_EVENTS.output(&ctx, event, 0);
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
    let event = FILE_ACTION_BUF.get_ptr_mut(0).ok_or(1u32)?;
    let event = unsafe { &mut *event };

    event.pid = ctx.tgid();
    event.ppid = get_ppid(&ctx).unwrap_or(0);
    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;
    event.action_type = FILE_ACTION_UNLINK;

    // pathname pointer is at offset 24 in sys_enter_unlinkat
    let filename_ptr: *const u8 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    unsafe {
        bpf_probe_read_user_str_bytes(filename_ptr, &mut event.filename).map_err(|_| 1u32)?;
    }

    FILE_ACTION_EVENTS.output(&ctx, event, 0);
    Ok(0)
}

fn get_ppid(_ctx: &TracePointContext) -> Option<u32> {
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
        return None;
    }

    // These offsets are for Ubuntu 24.04 (Kernel 6.8.0)
    // Warning: These are hardcoded and fragile without BPF CO-RE.
    let real_parent_offset = 1216;
    let tgid_offset = 1112;

    unsafe {
        let parent_task_ptr: *const usize = (task + real_parent_offset) as *const usize;
        let parent_task = bpf_probe_read_kernel(parent_task_ptr).ok()?;

        let ppid_ptr: *const u32 = (parent_task + tgid_offset) as *const u32;
        Some(bpf_probe_read_kernel(ppid_ptr).ok()?)
    }
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
