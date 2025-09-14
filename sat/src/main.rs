use std::{path::PathBuf, sync::Arc};

use aya::{programs::UProbe, util::online_cpus};
use bytes::BytesMut;
use clap::Parser;
use log::info;
#[rustfmt::skip]
use log::{debug, warn};
use sat_common::{Event, cookies};
use tokio::signal;

#[derive(Debug, Parser)]
struct Opt {
    #[clap(long)]
    pid: Option<i32>,

    #[clap(short, long)]
    path: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    let Opt { pid, path } = opt;

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/sat"
    )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    let alloc_symbols = vec!["__rust_alloc", "__rust_alloc_zeroed"];
    let dealloc_symbols = vec!["__rust_dealloc"];
    let realloc_symbols = vec!["__rust_realloc"];

    let mut events = aya::maps::PerfEventArray::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let stack_traces = Arc::new(aya::maps::StackTraceMap::try_from(
        ebpf.take_map("STACK_TRACES").unwrap(),
    )?);

    for cpu_id in online_cpus().map_err(|(_, error)| error)? {
        let mut seq_id = 0;
        let event_buf = events.open(cpu_id, None)?;

        pub const EVENT_PER_OUT_BUFFER: usize = 1024;
        let stack_traces = stack_traces.clone();
        tokio::task::spawn(async move {
            let mut buffers: Vec<_> = (0..10)
                .map(|_| {
                    BytesMut::with_capacity(
                        std::mem::size_of::<sat_common::Event>() * EVENT_PER_OUT_BUFFER,
                    )
                })
                .collect();
            let mut event_buf =
                tokio::io::unix::AsyncFd::with_interest(event_buf, tokio::io::Interest::READABLE)?;

            loop {
                let mut events = event_buf.readable_mut().await.unwrap();
                let event_stats = events.get_inner_mut().read_events(&mut buffers).unwrap();
                events.clear_ready();
                if event_stats.lost > 0 {
                    warn!(
                        "Collector lagging on probes, lost {} events",
                        event_stats.lost
                    );
                }
                // TODO: move actual computation to another thread to reduce
                // the risk of lag
                // TODO: make reading events parallel
                for event_index in 0..event_stats.read {
                    let buffer_index = event_index / EVENT_PER_OUT_BUFFER;
                    let event_index = (event_index / EVENT_PER_OUT_BUFFER) * EVENT_PER_OUT_BUFFER;
                    let begin = event_index * std::mem::size_of::<Event>();
                    let end = begin + std::mem::size_of::<Event>();
                    let event = &buffers[buffer_index][begin..end];
                    // sadly aya::Pod doesn't seem to include the conversion method,
                    // so let's draft one
                    let event = event as *const [u8];
                    let event: *const Event = event.cast();
                    let event = unsafe { std::ptr::read_unaligned(event) };
                    info!("{}", event_to_string(&event, cpu_id, seq_id));
                    let stack = stack_traces.get(&(event.stack_id as u32), 0).unwrap();
                    for frame in stack.frames() {
                        info!("ip={}", frame.ip)
                    }
                    seq_id += 1;
                }
            }
            Ok::<_, anyhow::Error>(())
        });
    }

    let program: &mut UProbe = ebpf.program_mut("sat").unwrap().try_into()?;
    program.load()?;

    let mut alloc_probes = Vec::new();
    for symbol in alloc_symbols {
        alloc_probes.push(program.attach(symbol, &path, pid, Some(sat_common::cookies::ALLOC))?);
    }
    info!("Attached alloc probes");

    let mut dealloc_probes = Vec::new();
    for symbol in dealloc_symbols {
        dealloc_probes.push(program.attach(
            symbol,
            &path,
            pid,
            Some(sat_common::cookies::DEALLOC),
        )?);
    }
    info!("Attached dealloc probes");

    let mut realloc_probes = Vec::new();
    for symbol in realloc_symbols {
        realloc_probes.push(program.attach(
            symbol,
            &path,
            pid,
            Some(sat_common::cookies::REALLOC),
        )?);
    }
    info!("Attached realloc probes");

    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");
    ctrl_c.await?;
    println!("Exiting...");
    info!("Deregistering alloc probes...");
    for probe in alloc_probes {
        program.detach(probe)?;
    }
    info!("Deregistering dealloc probes...");
    for probe in dealloc_probes {
        program.detach(probe)?;
    }
    info!("Deregistering realloc probes...");
    for probe in realloc_probes {
        program.detach(probe)?;
    }

    Ok(())
}

fn event_to_string(event: &Event, cpu_id: u32, seq_id: u32) -> String {
    match event.cookie as u64 {
        cookies::ALLOC => {
            format!(
                "[cpu={}, seq={}]alloc(size={:#x}, align={}) on stack={}",
                cpu_id, seq_id, event.size, event.alignment, event.stack_id
            )
        }
        cookies::DEALLOC => {
            format!(
                "[cpu={}, seq={}]dealloc(ptr={:#x}, size={:#x}, align={}) on stack={}",
                cpu_id, seq_id, event.ptr, event.size, event.alignment, event.stack_id
            )
        }
        cookies::REALLOC => {
            format!(
                "[cpu={}, seq={}]realloc(ptr={:#x}, old_size={:#x}, align={}, new_size={}) on stack={}",
                cpu_id,
                seq_id,
                event.ptr,
                event.size,
                event.alignment,
                event.new_size,
                event.stack_id
            )
        }
        _ => "unknown event".into(),
    }
}
