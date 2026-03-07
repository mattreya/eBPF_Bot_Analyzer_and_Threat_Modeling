use rusqlite::{params, Connection, Result};
use bot_analyzer_common::{BindEvent, ConnectEvent, ExecEvent, FileActionEvent, OpenEvent};

pub fn init_db(path: &str) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS exec_events (
            id INTEGER PRIMARY KEY,
            pid INTEGER,
            ppid INTEGER,
            comm TEXT,
            filename TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS open_events (
            id INTEGER PRIMARY KEY,
            pid INTEGER,
            comm TEXT,
            filename TEXT,
            flags INTEGER,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS connect_events (
            id INTEGER PRIMARY KEY,
            pid INTEGER,
            comm TEXT,
            addr TEXT,
            port INTEGER,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS bind_events (
            id INTEGER PRIMARY KEY,
            pid INTEGER,
            comm TEXT,
            addr TEXT,
            port INTEGER,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS file_action_events (
            id INTEGER PRIMARY KEY,
            pid INTEGER,
            comm TEXT,
            filename TEXT,
            action TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )",
        [],
    )?;
    Ok(conn)
}

pub fn log_exec_event(conn: &Connection, event: &ExecEvent) -> Result<()> {
    let comm = String::from_utf8_lossy(&event.comm).trim_matches(char::from(0)).to_string();
    let filename = String::from_utf8_lossy(&event.filename).trim_matches(char::from(0)).to_string();
    conn.execute(
        "INSERT INTO exec_events (pid, ppid, comm, filename) VALUES (?1, ?2, ?3, ?4)",
        params![event.pid, event.ppid, comm, filename],
    )?;
    Ok(())
}

pub fn log_connect_event(conn: &Connection, event: &ConnectEvent) -> Result<()> {
    let comm = String::from_utf8_lossy(&event.comm).trim_matches(char::from(0)).to_string();
    let addr = format!("{}.{}.{}.{}", event.addr[0], event.addr[1], event.addr[2], event.addr[3]);
    conn.execute(
        "INSERT INTO connect_events (pid, comm, addr, port) VALUES (?1, ?2, ?3, ?4)",
        params![event.pid, comm, addr, event.port],
    )?;
    Ok(())
}

pub fn log_bind_event(conn: &Connection, event: &BindEvent) -> Result<()> {
    let comm = String::from_utf8_lossy(&event.comm).trim_matches(char::from(0)).to_string();
    let addr = format!("{}.{}.{}.{}", event.addr[0], event.addr[1], event.addr[2], event.addr[3]);
    conn.execute(
        "INSERT INTO bind_events (pid, comm, addr, port) VALUES (?1, ?2, ?3, ?4)",
        params![event.pid, comm, addr, event.port],
    )?;
    Ok(())
}

pub fn log_open_event(conn: &Connection, event: &OpenEvent) -> Result<()> {
    let comm = String::from_utf8_lossy(&event.comm).trim_matches(char::from(0)).to_string();
    let filename = String::from_utf8_lossy(&event.filename).trim_matches(char::from(0)).to_string();
    conn.execute(
        "INSERT INTO open_events (pid, comm, filename, flags) VALUES (?1, ?2, ?3, ?4)",
        params![event.pid, comm, filename, event.flags],
    )?;
    Ok(())
}

pub fn log_file_action_event(conn: &Connection, event: &FileActionEvent) -> Result<()> {
    let comm = String::from_utf8_lossy(&event.comm).trim_matches(char::from(0)).to_string();
    let filename = String::from_utf8_lossy(&event.filename).trim_matches(char::from(0)).to_string();
    let action = match event.action {
        1 => "mkdir",
        2 => "unlink",
        _ => "unknown",
    };
    conn.execute(
        "INSERT INTO file_action_events (pid, comm, filename, action) VALUES (?1, ?2, ?3, ?4)",
        params![event.pid, comm, filename, action],
    )?;
    Ok(())
}
