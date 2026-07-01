#![no_std]

pub const FILE_ACTION_MKDIR: u32 = 1;
pub const FILE_ACTION_UNLINK: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    pub pid: u32,
    pub ppid: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 128],
    pub _padding: u64, // Ensure 8-byte alignment and total size multiple of 8
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenEvent {
    pub pid: u32,
    pub ppid: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 128],
    pub flags: u32,
    pub _padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectEvent {
    pub pid: u32,
    pub ppid: u32,
    pub comm: [u8; 16],
    pub addr: [u8; 4],
    pub port: u16,
    pub _padding: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileActionEvent {
    pub pid: u32,
    pub ppid: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 128],
    pub action_type: u32,
    pub _padding: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ExecEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for OpenEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ConnectEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FileActionEvent {}
