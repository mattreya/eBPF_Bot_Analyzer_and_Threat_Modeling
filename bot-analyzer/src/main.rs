mod db;

use aya::maps::perf::AsyncPerfEventArray;
use aya::programs::TracePoint;
use aya::Ebpf;
#[cfg(not(test))]
use aya::include_bytes_aligned;
use aya_log::EbpfLogger;
use bot_analyzer_common::{ConnectEvent, ExecEvent, FileActionEvent, OpenEvent};
use bytes::BytesMut;
use futures::stream::{FuturesUnordered, StreamExt};
use log::{error, info, warn};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::signal;
use tokio::sync::Mutex;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let conn = Arc::new(Mutex::new(db::init_db("behavioral_data.db")?));
    info!("Database initialized.");

    #[cfg(not(test))]
    #[cfg(debug_assertions)]
    let bpf_data = include_bytes_aligned!("../../target/bpfel-unknown-none/debug/bot-analyzer-ebpf");
    #[cfg(not(test))]
    #[cfg(not(debug_assertions))]
    let bpf_data = include_bytes_aligned!("../../target/bpfel-unknown-none/release/bot-analyzer-ebpf");
    #[cfg(test)]
    let bpf_data = &[];

    let mut bpf = match Ebpf::load(bpf_data) {
        Ok(b) => b,
        Err(e) => {
            error!(
                "Failed to load eBPF bytecode: {}. (Expected if not compiled for BPF target)",
                e
            );
            info!("Waiting for Ctrl+C (running without eBPF)...");
            signal::ctrl_c().await?;
            return Ok(());
        }
    };

    if let Err(e) = EbpfLogger::init(&mut bpf) {
        warn!("failed to initialize eBPF logger: {}", e);
    }

    let program_exec: &mut TracePoint = bpf.program_mut("sched_process_exec").expect("sched_process_exec program not found").try_into()?;
    program_exec.load()?;
    program_exec.attach("sched", "sched_process_exec")?;

    let program_open: &mut TracePoint = bpf.program_mut("sys_enter_openat").expect("sys_enter_openat program not found").try_into()?;
    program_open.load()?;
    program_open.attach("syscalls", "sys_enter_openat")?;

    let program_connect: &mut TracePoint = bpf.program_mut("sys_enter_connect").expect("sys_enter_connect program not found").try_into()?;
    program_connect.load()?;
    program_connect.attach("syscalls", "sys_enter_connect")?;

    let program_mkdir: &mut TracePoint = bpf.program_mut("sys_enter_mkdirat").expect("sys_enter_mkdirat program not found").try_into()?;
    program_mkdir.load()?;
    program_mkdir.attach("syscalls", "sys_enter_mkdirat")?;

    let program_unlink: &mut TracePoint = bpf.program_mut("sys_enter_unlinkat").expect("sys_enter_unlinkat program not found").try_into()?;
    program_unlink.load()?;
    program_unlink.attach("syscalls", "sys_enter_unlinkat")?;

    let mut exec_perf_array = AsyncPerfEventArray::try_from(bpf.take_map("EXEC_EVENTS").expect("EXEC_EVENTS map not found"))?;
    let mut open_perf_array = AsyncPerfEventArray::try_from(bpf.take_map("OPEN_EVENTS").expect("OPEN_EVENTS map not found"))?;
    let mut connect_perf_array =
        AsyncPerfEventArray::try_from(bpf.take_map("CONNECT_EVENTS").expect("CONNECT_EVENTS map not found"))?;
    let mut file_action_perf_array =
        AsyncPerfEventArray::try_from(bpf.take_map("FILE_ACTION_EVENTS").expect("FILE_ACTION_EVENTS map not found"))?;

    let online_cpus = aya::util::online_cpus()
        .map_err(|(_, e)| anyhow::anyhow!("Failed to get online CPUs: {}", e))?;

    let mut tasks = FuturesUnordered::<Pin<Box<dyn Future<Output = ()>>>>::new();

    for cpu_id in online_cpus {
        let mut exec_buf = exec_perf_array.open(cpu_id, None)?;
        let mut open_buf = open_perf_array.open(cpu_id, None)?;
        let mut connect_buf = connect_perf_array.open(cpu_id, None)?;
        let mut file_action_buf = file_action_perf_array.open(cpu_id, None)?;

        let conn_exec = Arc::clone(&conn);
        tasks.push(Box::pin(async move {
            let mut buffers = (0..10)
                .map(|_| BytesMut::with_capacity(1024))
                .collect::<Vec<_>>();
            loop {
                match exec_buf.read_events(&mut buffers).await {
                    Ok(events) => {
                        for i in 0..events.read {
                            let buf = &buffers[i];
                            let event =
                                unsafe { (buf.as_ptr() as *const ExecEvent).read_unaligned() };
                            let conn = conn_exec.lock().await;
                            if let Err(e) = db::log_exec_event(&conn, &event) {
                                error!("Failed to log exec event: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        error!("Error reading exec events: {}", e);
                        break;
                    }
                }
            }
        }));

        let conn_open = Arc::clone(&conn);
        tasks.push(Box::pin(async move {
            let mut buffers = (0..10)
                .map(|_| BytesMut::with_capacity(1024))
                .collect::<Vec<_>>();
            loop {
                match open_buf.read_events(&mut buffers).await {
                    Ok(events) => {
                        for i in 0..events.read {
                            let buf = &buffers[i];
                            let event =
                                unsafe { (buf.as_ptr() as *const OpenEvent).read_unaligned() };
                            let conn = conn_open.lock().await;
                            if let Err(e) = db::log_open_event(&conn, &event) {
                                error!("Failed to log open event: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        error!("Error reading open events: {}", e);
                        break;
                    }
                }
            }
        }));

        let conn_connect = Arc::clone(&conn);
        tasks.push(Box::pin(async move {
            let mut buffers = (0..10)
                .map(|_| BytesMut::with_capacity(1024))
                .collect::<Vec<_>>();
            loop {
                match connect_buf.read_events(&mut buffers).await {
                    Ok(events) => {
                        for i in 0..events.read {
                            let buf = &buffers[i];
                            let event =
                                unsafe { (buf.as_ptr() as *const ConnectEvent).read_unaligned() };
                            let conn = conn_connect.lock().await;
                            if let Err(e) = db::log_connect_event(&conn, &event) {
                                error!("Failed to log connect event: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        error!("Error reading connect events: {}", e);
                        break;
                    }
                }
            }
        }));

        let conn_file_action = Arc::clone(&conn);
        tasks.push(Box::pin(async move {
            let mut buffers = (0..10)
                .map(|_| BytesMut::with_capacity(1024))
                .collect::<Vec<_>>();
            loop {
                match file_action_buf.read_events(&mut buffers).await {
                    Ok(events) => {
                        for i in 0..events.read {
                            let buf = &buffers[i];
                            let event =
                                unsafe { (buf.as_ptr() as *const FileActionEvent).read_unaligned() };
                            let conn = conn_file_action.lock().await;
                            if let Err(e) = db::log_file_action_event(&conn, &event) {
                                error!("Failed to log file action event: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        error!("Error reading file action events: {}", e);
                        break;
                    }
                }
            }
        }));
    }

    info!("Waiting for events... Press Ctrl+C to exit.");

    tokio::select! {
        _ = signal::ctrl_c() => info!("Exiting..."),
        _ = tasks.next() => info!("A task exited unexpectedly"),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bot_analyzer_common::{ExecEvent, FILE_ACTION_MKDIR};
    use tempfile::NamedTempFile;

    #[tokio::test]
    async fn test_db_init() {
        let tmp_file = NamedTempFile::new().unwrap();
        let path = tmp_file.path().to_str().unwrap();
        let res = db::init_db(path);
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_log_exec_event() {
        let tmp_file = NamedTempFile::new().unwrap();
        let path = tmp_file.path().to_str().unwrap();
        let conn = db::init_db(path).unwrap();

        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"test");
        let mut filename = [0u8; 128];
        filename[..8].copy_from_slice(b"/bin/ls\0");

        let event = ExecEvent {
            pid: 1234,
            ppid: 1,
            comm,
            filename,
        };

        let res = db::log_exec_event(&conn, &event);
        assert!(res.is_ok());

        let mut stmt = conn.prepare("SELECT pid, comm, ppid FROM exec_events").unwrap();
        let mut rows = stmt.query([]).unwrap();
        let row = rows.next().unwrap().unwrap();
        let pid: u32 = row.get(0).unwrap();
        let comm_str: String = row.get(1).unwrap();
        let ppid: u32 = row.get(2).unwrap();

        assert_eq!(pid, 1234);
        assert_eq!(ppid, 1);
        assert_eq!(comm_str, "test");
    }

    #[tokio::test]
    async fn test_log_open_event() {
        let tmp_file = NamedTempFile::new().unwrap();
        let path = tmp_file.path().to_str().unwrap();
        let conn = db::init_db(path).unwrap();

        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"test");
        let mut filename = [0u8; 128];
        filename[..9].copy_from_slice(b"/etc/pwd\0");

        let event = OpenEvent {
            pid: 1234,
            ppid: 1,
            comm,
            filename,
            flags: 0,
            _padding: 0,
        };

        let res = db::log_open_event(&conn, &event);
        assert!(res.is_ok());

        let mut stmt = conn.prepare("SELECT pid, filename, ppid FROM open_events").unwrap();
        let mut rows = stmt.query([]).unwrap();
        let row = rows.next().unwrap().unwrap();
        let pid: u32 = row.get(0).unwrap();
        let filename_str: String = row.get(1).unwrap();
        let ppid: u32 = row.get(2).unwrap();

        assert_eq!(pid, 1234);
        assert_eq!(ppid, 1);
        assert_eq!(filename_str, "/etc/pwd");
    }

    #[tokio::test]
    async fn test_log_connect_event() {
        let tmp_file = NamedTempFile::new().unwrap();
        let path = tmp_file.path().to_str().unwrap();
        let conn = db::init_db(path).unwrap();

        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"test");

        let event = ConnectEvent {
            pid: 1234,
            ppid: 1,
            comm,
            addr: [127, 0, 0, 1],
            port: 8080,
            _padding: 0,
        };

        let res = db::log_connect_event(&conn, &event);
        assert!(res.is_ok());

        let mut stmt = conn.prepare("SELECT pid, addr, port, ppid FROM connect_events").unwrap();
        let mut rows = stmt.query([]).unwrap();
        let row = rows.next().unwrap().unwrap();
        let pid: u32 = row.get(0).unwrap();
        let addr_str: String = row.get(1).unwrap();
        let port: u16 = row.get(2).unwrap();
        let ppid: u32 = row.get(3).unwrap();

        assert_eq!(pid, 1234);
        assert_eq!(ppid, 1);
        assert_eq!(addr_str, "127.0.0.1");
        assert_eq!(port, 8080);
    }

    #[tokio::test]
    async fn test_log_file_action_event() {
        let tmp_file = NamedTempFile::new().unwrap();
        let path = tmp_file.path().to_str().unwrap();
        let conn = db::init_db(path).unwrap();

        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"test");
        let mut filename = [0u8; 128];
        filename[..13].copy_from_slice(b"/tmp/testdir\0");

        let event = FileActionEvent {
            pid: 1234,
            ppid: 1,
            comm,
            filename,
            action_type: FILE_ACTION_MKDIR,
            _padding: 0,
        };

        let res = db::log_file_action_event(&conn, &event);
        assert!(res.is_ok());

        let mut stmt = conn
            .prepare("SELECT pid, filename, action_type, ppid FROM file_action_events")
            .unwrap();
        let mut rows = stmt.query([]).unwrap();
        let row = rows.next().unwrap().unwrap();
        let pid: u32 = row.get(0).unwrap();
        let filename_str: String = row.get(1).unwrap();
        let action_type: u32 = row.get(2).unwrap();
        let ppid: u32 = row.get(3).unwrap();

        assert_eq!(pid, 1234);
        assert_eq!(ppid, 1);
        assert_eq!(filename_str, "/tmp/testdir");
        assert_eq!(action_type, FILE_ACTION_MKDIR);
    }
}
