#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext, bindings::pt_regs, helpers::generated::bpf_get_attach_cookie, macros::uprobe,
    programs::ProbeContext,
};
use aya_log_ebpf::info;

#[uprobe]
pub fn sat(ctx: ProbeContext) -> u32 {
    match try_sat(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sat(ctx: ProbeContext) -> Result<u32, u32> {
    let cookie = unsafe { bpf_get_attach_cookie(ctx.as_ptr()) };
    match cookie {
        sat_common::cookies::ALLOC => {
            let alignment: usize = ctx.arg(0).unwrap();
            let size: usize = ctx.arg(1).unwrap();
            let ebp = unsafe { *ctx.regs }.rbp;
            info!(
                &ctx,
                "alloc of size {} and align {}, return=0x{:p}", size, alignment, ebp
            );
        }
        sat_common::cookies::DEALLOC => {
            let ptr: usize = ctx.arg(0).unwrap();
            let alignment: usize = ctx.arg(1).unwrap();
            let size: usize = ctx.arg(2).unwrap();
            info!(
                &ctx,
                "dealloc 0x{:p} of size {} and align {}", ptr, size, alignment
            );
        }
        sat_common::cookies::REALLOC => {
            let ptr: usize = ctx.arg(0).unwrap();
            let alignment: usize = ctx.arg(1).unwrap();
            let old_size: usize = ctx.arg(2).unwrap();
            let new_size: usize = ctx.arg(3).unwrap();
            info!(
                &ctx,
                "realloc 0x{:p} from size {} to size {} with align {}",
                ptr,
                old_size,
                new_size,
                alignment
            );
        }
        _ => {}
    }
    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
