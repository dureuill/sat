#![no_std]

pub mod cookies {
    pub const ALLOC: u64 = 100;
    pub const DEALLOC: u64 = 101;
    pub const REALLOC: u64 = 102;
}

#[cfg_attr(feature = "user", derive(Clone, Copy))]
pub struct Event {
    pub cookie: u8,
    pub tgid: u32,
    pub stack_id: i64,
    pub size: u32,
    pub alignment: u16,
    pub ptr: usize,
    pub new_size: u32,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}
