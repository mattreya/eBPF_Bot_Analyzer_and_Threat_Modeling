use rusqlite::{params, Connection, Result};
use bot_analyzer_common::{ConnectEvent, ExecEvent, OpenEvent, FileActionEvent};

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
            ppid INTEGER,
            comm TEXT,
            filename TEXT,
            flags INTEGER,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )",
        [],
    )?;
    // Migration for older open_events table without ppid
    {
        let mut stmt = conn.prepare("PRAGMA table_info(open_events)")?;
        let mut rows = stmt.query([])?;
        let mut has_ppid = false;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name == "ppid" {
                has_ppid = true;
                break;
            }
        }
        if !has_ppid {
            conn.execute("ALTER TABLE open_events ADD COLUMN ppid INTEGER", [])?;
        }
    }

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
    // Migration for older connect_events table without ppid
    {
        let mut stmt = conn.prepare("PRAGMA table_info(connect_events)")?;
        let mut rows = stmt.query([])?;
        let mut has_ppid = false;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name == "ppid" {
                has_ppid = true;
                break;
            }
        }
        if !has_ppid {
            conn.execute("ALTER TABLE connect_events ADD COLUMN ppid INTEGER", [])?;
        }
    }

    conn.execute(
        "CREATE TABLE IF NOT EXISTS file_action_events (
            id INTEGER PRIMARY KEY,
            pid INTEGER,
            ppid INTEGER,
            comm TEXT,
            filename TEXT,
            action_type INTEGER,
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
    conn.execute(
        "INSERT INTO file_action_events (pid, ppid, comm, filename, action_type) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![event.pid, event.ppid, comm, filename, event.action_type],
    )?;
    Ok(())
}
