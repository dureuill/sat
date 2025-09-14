use std::path::PathBuf;

use anyhow::Context;
use aya::programs::UProbe;
use clap::Parser;
use log::info;
#[rustfmt::skip]
use log::{debug, warn};
use object::{Object as _, ObjectSymbol};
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

    let mut alloc_symbols = Vec::new();
    let mut dealloc_symbols = Vec::new();
    let mut realloc_symbols = Vec::new();

    let file = std::fs::read(&path)
        .with_context(|| format!("while reading file a;t `{}`", path.display()))?;
    let file = object::File::parse(file.as_slice()).with_context(|| {
        format!(
            "could not parse file at `{}` as an object file",
            path.display()
        )
    })?;

    let object_map = file.symbol_map();

    let loc = object_map.get(0x7fdc3d343600).unwrap().name();
    println!("{loc}");

    for symbol in file.symbols() {
        let Ok(name) = symbol.name() else {
            continue;
        };

        if name.contains("alloc") {
            let Ok((demangled, rest)) = ast_demangle::rust_v0::Symbol::parse_from_str(name) else {
                let demangled = symbolic_demangle::demangle(name);

                if demangled.contains("__rust") {
                    println!("could not demangle {demangled} | {name}");
                }
                continue;
            };
            let Some(krate) = demangled.instantiating_crate.clone() else {
                continue;
            };

            if !demangled
                .display(ast_demangle::rust_v0::DisplayStyle::Long)
                .to_string()
                .contains("alloc::realloc")
            {
                continue;
            }

            let path = demangled.path.clone();
            println!(
                "{}..{name}",
                demangled.display(ast_demangle::rust_v0::DisplayStyle::Long)
            );
            let demangled = rustc_demangle::demangle(name).to_string();
            if demangled.contains("alloc::dealloc") {
                println!("rustc={:#}\n\n", demangled);
            }
        }

        let demangled = symbolic_demangle::demangle(name);
        if demangled == "alloc::alloc::alloc" || demangled == "alloc::alloc::alloc_zeroed" {
            alloc_symbols.push(name);
        } else if demangled == "alloc::alloc::dealloc" {
            dealloc_symbols.push(name);
        } else if demangled == "alloc::alloc::realloc" {
            realloc_symbols.push(name);
        }
    }
    info!(
        "Collected {} alloc symbols, {} dealloc symbols and {} realloc symbols",
        alloc_symbols.len(),
        dealloc_symbols.len(),
        realloc_symbols.len(),
    );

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
