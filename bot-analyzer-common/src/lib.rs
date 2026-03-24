#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    pub pid: u32,
    pub ppid: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 128],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenEvent {
    pub pid: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 128],
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectEvent {
    pub pid: u32,
    pub comm: [u8; 16],
    pub addr: [u8; 4],
    pub port: u16,
    pub _padding: [u8; 2],
}

pub const FILE_ACTION_MKDIR: u8 = 1;
pub const FILE_ACTION_UNLINK: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileActionEvent {
    pub pid: u32,
    pub action: u8, // 1 for mkdir, 2 for unlink
    pub comm: [u8; 16],
    pub filename: [u8; 128],
    pub _padding: [u8; 3], // 4-byte alignment
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ExecEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for OpenEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ConnectEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FileActionEvent {}
