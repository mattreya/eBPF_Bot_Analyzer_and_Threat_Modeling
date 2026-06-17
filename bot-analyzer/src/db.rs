use rusqlite::{params, Connection, Result};
use bot_analyzer_common::{ConnectEvent, ExecEvent, OpenEvent, FileActionEvent, FILE_ACTION_MKDIR, FILE_ACTION_UNLINK};

pub fn init_db(path: &str) -> Result<Connection> {
    let conn = Connection::open(path)?;

    // Migration: add ppid if it doesn't exist
    let table_names = ["exec_events", "open_events", "connect_events"];
    for table in table_names {
        if table_exists(&conn, table)? {
            if !column_exists(&conn, table, "ppid")? {
                conn.execute(&format!("ALTER TABLE {} ADD COLUMN ppid INTEGER", table), [])?;
            }
        }
    }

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
            ppid INTEGER,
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
            ppid INTEGER,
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
            ppid INTEGER,
            comm TEXT,
            filename TEXT,
            action_type TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )",
        [],
    )?;
    Ok(conn)
}

fn table_exists(conn: &Connection, table_name: &str) -> Result<bool> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?1")?;
    Ok(stmt.exists(params![table_name])?)
}

fn column_exists(conn: &Connection, table_name: &str, column_name: &str) -> Result<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", table_name))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column_name {
            return Ok(true);
        }
    }
    Ok(false)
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
        "INSERT INTO connect_events (pid, ppid, comm, addr, port) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![event.pid, event.ppid, comm, addr, event.port],
    )?;
    Ok(())
}

pub fn log_open_event(conn: &Connection, event: &OpenEvent) -> Result<()> {
    let comm = String::from_utf8_lossy(&event.comm).trim_matches(char::from(0)).to_string();
    let filename = String::from_utf8_lossy(&event.filename).trim_matches(char::from(0)).to_string();
    conn.execute(
        "INSERT INTO open_events (pid, ppid, comm, filename, flags) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![event.pid, event.ppid, comm, filename, event.flags],
    )?;
    Ok(())
}

pub fn log_file_action_event(conn: &Connection, event: &FileActionEvent) -> Result<()> {
    let comm = String::from_utf8_lossy(&event.comm).trim_matches(char::from(0)).to_string();
    let filename = String::from_utf8_lossy(&event.filename).trim_matches(char::from(0)).to_string();
    let action_str = match event.action_type {
        FILE_ACTION_MKDIR => "MKDIR",
        FILE_ACTION_UNLINK => "UNLINK",
        _ => "UNKNOWN",
    };
    conn.execute(
        "INSERT INTO file_action_events (pid, ppid, comm, filename, action_type) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![event.pid, event.ppid, comm, filename, action_str],
    )?;
    Ok(())
}
