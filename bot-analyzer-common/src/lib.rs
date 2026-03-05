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

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BindEvent {
    pub pid: u32,
    pub comm: [u8; 16],
    pub addr: [u8; 4],
    pub port: u16,
    pub _padding: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileActionEvent {
    pub pid: u32,
    pub comm: [u8; 16],
    pub filename: [u8; 128],
    pub action: u32, // 1 for mkdir, 2 for unlink
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ExecEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for OpenEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ConnectEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for BindEvent {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FileActionEvent {}
