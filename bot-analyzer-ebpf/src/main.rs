#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_get_current_comm,
    macros::{map, tracepoint},
    maps::PerfEventArray,
    programs::TracePointContext,
    EbpfContext,
};
use bot_analyzer_common::{ExecEvent, OpenEvent};

#[map]
static EXEC_EVENTS: PerfEventArray<ExecEvent> = PerfEventArray::new(0);

#[map]
static OPEN_EVENTS: PerfEventArray<OpenEvent> = PerfEventArray::new(0);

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
        ppid: 0, // TODO: Extract PPID from task structure or tracepoint
        comm: [0; 16],
        filename: [0; 128],
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // TODO: Extract filename from tracepoint arguments.
    // In sched_process_exec, the filename is typically available in the tracepoint data.
    // Example: unsafe { ctx.read_at::<*const u8>(offset) }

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
        flags: 0, // TODO: Extract flags from tracepoint arguments
    };

    event.comm = bpf_get_current_comm().map_err(|_| 1u32)?;

    // TODO: Extract filename from tracepoint arguments (usually the second argument for openat)

    OPEN_EVENTS.output(&ctx, &event, 0);
    Ok(0)
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
