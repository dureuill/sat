#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    bindings::BPF_F_USER_STACK,
    helpers::generated::bpf_get_attach_cookie,
    macros::{map, uprobe},
    programs::ProbeContext,
};
use aya_log_ebpf::{debug, error};
use sat_common::Event;

#[uprobe]
pub fn sat(ctx: ProbeContext) -> u32 {
    match try_sat(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

#[map]
static EVENTS: aya_ebpf::maps::PerfEventArray<Event> = aya_ebpf::maps::PerfEventArray::new(0);
#[map]
static STACK_TRACES: aya_ebpf::maps::StackTrace =
    aya_ebpf::maps::StackTrace::with_max_entries(1024, 0);

fn try_sat(ctx: ProbeContext) -> Result<u32, u32> {
    let tgid = ctx.tgid();
    let cookie = unsafe { bpf_get_attach_cookie(ctx.as_ptr()) };

    let stack_id = match unsafe { STACK_TRACES.get_stackid(&ctx, BPF_F_USER_STACK.into()) } {
        Ok(stack_id) => stack_id,
        Err(stack_id) => {
            error!(&ctx, "could not get stack with id {}", stack_id);
            return Ok(0);
        }
    };

    match cookie {
        sat_common::cookies::ALLOC => {
            let size: usize = ctx.arg(0).unwrap();
            let alignment: usize = ctx.arg(1).unwrap();
            let event = Event {
                cookie: cookie as u8,
                tgid,
                stack_id,
                size: size as u32,
                alignment: alignment as u16,
                ptr: 0,
                new_size: 0,
            };
            EVENTS.output(&ctx, &event, 0);
            debug!(&ctx, "alloc of size {} and align {}", size, alignment);
        }
        sat_common::cookies::DEALLOC => {
            let ptr: usize = ctx.arg(0).unwrap();
            let size: usize = ctx.arg(1).unwrap();
            let alignment: usize = ctx.arg(2).unwrap();
            let event = Event {
                cookie: cookie as u8,
                tgid,
                stack_id,
                size: size as u32,
                alignment: alignment as u16,
                ptr,
                new_size: 0,
            };
            EVENTS.output(&ctx, &event, 0);
            debug!(
                &ctx,
                "dealloc 0x{:p} of size {} and align {}", ptr, size, alignment
            );
        }
        sat_common::cookies::REALLOC => {
            let ptr: usize = ctx.arg(0).unwrap();
            let old_size: usize = ctx.arg(1).unwrap();
            let alignment: usize = ctx.arg(2).unwrap();
            let new_size: usize = ctx.arg(3).unwrap();
            let event = Event {
                cookie: cookie as u8,
                tgid,
                stack_id,
                size: old_size as u32,
                alignment: alignment as u16,
                ptr,
                new_size: new_size as u32,
            };
            EVENTS.output(&ctx, &event, 0);
            debug!(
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
