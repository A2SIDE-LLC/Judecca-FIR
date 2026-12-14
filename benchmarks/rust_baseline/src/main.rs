//! CLI runner for the JUDECCA same-policy Rust baseline (B01-B12).
//!
//! Subcommands:
//!   verify --workload B01 [--profile release-poll|release-fuel] [--initial-state 0]
//!   bench  --workload B01 [--profile release-poll|release-fuel] [--initial-state 0]
//!          [--warmup 5] [--iterations 30] [--min-kernel-ms 100] [--batch-size N]

use std::env;
use std::hint::black_box;
use std::process;
use std::time::Instant;

use judecca_rust_baseline::{execute_workload, DynamicDispatcher, Profile, RunObservation};

#[cfg(unix)]
fn process_cpu_ns_and_peak_rss() -> (u128, u64) {
    // Use Linux /proc/self/stat & /proc/self/status via pure std (no libc dependency).
    let mut rss_bytes = 0u64;
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                if let Some(kb_str) = rest.split_whitespace().next() {
                    if let Ok(kb) = kb_str.parse::<u64>() {
                        rss_bytes = kb * 1024;
                    }
                }
            }
        }
    }
    let mut cpu_ns = 0u128;
    if let Ok(stat) = std::fs::read_to_string("/proc/self/stat") {
        // Fields after the closing ')' of comm: index 11 = utime, 12 = stime (in clock ticks, usually 100 Hz).
        if let Some(pos) = stat.rfind(')') {
            let fields: Vec<&str> = stat[pos + 1..].split_whitespace().collect();
            if fields.len() > 13 {
                let utime: u128 = fields[11].parse().unwrap_or(0);
                let stime: u128 = fields[12].parse().unwrap_or(0);
                // Linux standard USER_HZ = 100 (10_000_000 ns per tick).
                cpu_ns = (utime + stime) * 10_000_000;
            }
        }
    }
    (cpu_ns, rss_bytes)
}

#[cfg(not(unix))]
fn process_cpu_ns_and_peak_rss() -> (u128, u64) {
    (0, 0)
}

fn json_u8_array(v: &[u8]) -> String {
    let items: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    format!("[{}]", items.join(","))
}

fn json_u128_array(v: &[u128]) -> String {
    let items: Vec<String> = v.iter().map(|x| x.to_string()).collect();
    format!("[{}]", items.join(","))
}

fn json_f64_array(v: &[f64]) -> String {
    let items: Vec<String> = v.iter().map(|x| format!("{:.3}", x)).collect();
    format!("[{}]", items.join(","))
}

fn format_obs(obs: &RunObservation) -> String {
    let ret = match obs.return_value {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    };
    format!(
        "{{\"output\":{},\"return_value\":{},\"state\":{},\"epoch\":{},\"live_slots\":{},\"allocation_count\":{}}}",
        json_u8_array(&obs.output),
        ret,
        obs.state,
        obs.epoch,
        obs.live_slots,
        obs.allocation_count
    )
}

fn median_f64(vals: &[f64]) -> f64 {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mid = s.len() / 2;
    if s.len() % 2 == 1 {
        s[mid]
    } else {
        (s[mid - 1] + s[mid]) / 2.0
    }
}

fn p95_f64(vals: &[f64]) -> f64 {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((s.len() * 95 + 99) / 100).saturating_sub(1).min(s.len() - 1);
    s[idx]
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: rust_baseline <verify|bench> --workload B01 [--profile release-poll|release-fuel] [--initial-state 0] [--warmup 5] [--iterations 30] [--min-kernel-ms 100] [--batch-size N]");
        process::exit(2);
    }
    let cmd = args[1].as_str();
    let mut workload = String::new();
    let mut profile = Profile::ReleasePoll;
    let mut initial_state: u8 = 0;
    let mut warmup: usize = 5;
    let mut iterations: usize = 30;
    let mut min_kernel_ms: u64 = 100;
    let mut explicit_batch: Option<usize> = None;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--workload" => {
                i += 1;
                workload = args.get(i).cloned().unwrap_or_default();
            }
            "--profile" => {
                i += 1;
                let p = args.get(i).map(|s| s.as_str()).unwrap_or("");
                profile = Profile::parse(p).unwrap_or_else(|e| {
                    eprintln!("ERROR: {e}");
                    process::exit(2);
                });
            }
            "--initial-state" => {
                i += 1;
                initial_state = args
                    .get(i)
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or_else(|| {
                        eprintln!("ERROR: invalid --initial-state");
                        process::exit(2);
                    });
            }
            "--warmup" => {
                i += 1;
                warmup = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(5);
            }
            "--iterations" => {
                i += 1;
                iterations = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(30);
            }
            "--min-kernel-ms" => {
                i += 1;
                min_kernel_ms = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(100);
            }
            "--batch-size" => {
                i += 1;
                explicit_batch = args.get(i).and_then(|s| s.parse().ok());
            }
            other => {
                eprintln!("ERROR: unknown flag {other}");
                process::exit(2);
            }
        }
        i += 1;
    }

    if workload.is_empty() {
        eprintln!("ERROR: --workload is required");
        process::exit(2);
    }

    let dispatcher = DynamicDispatcher::default();

    match cmd {
        "verify" => {
            let obs = execute_workload(&workload, profile, initial_state, &dispatcher)
                .unwrap_or_else(|e| {
                    eprintln!("ERROR: {} {}", e.code, e.message);
                    process::exit(1);
                });
            println!(
                "{{\"workload\":\"{}\",\"profile\":\"{}\",\"initial_state\":{},\"observation\":{}}}",
                workload,
                profile.as_str(),
                initial_state,
                format_obs(&obs)
            );
        }
        "bench" => {
            // 1. Verify once and capture reference observation
            let ref_obs = execute_workload(&workload, profile, initial_state, &dispatcher)
                .unwrap_or_else(|e| {
                    eprintln!("ERROR: {} {}", e.code, e.message);
                    process::exit(1);
                });

            // 2. Calibrate batch size so each iteration takes >= min_kernel_ms
            let min_ns = (min_kernel_ms as u128) * 1_000_000;
            let batch_size: usize = if let Some(b) = explicit_batch {
                b.max(1)
            } else if min_ns == 0 {
                1
            } else {
                let mut probe: usize = 64;
                loop {
                    let t0 = Instant::now();
                    for _ in 0..probe {
                        let r = execute_workload(
                            black_box(&workload),
                            profile,
                            black_box(initial_state),
                            &dispatcher,
                        )
                        .unwrap();
                        black_box(r);
                    }
                    let dt = t0.elapsed().as_nanos();
                    if dt >= 20_000_000 || probe >= 20_000_000 {
                        let per_op = (dt as f64 / probe as f64).max(1.0);
                        let needed = ((min_ns as f64) * 1.15 / per_op).ceil() as usize;
                        break needed.max(1);
                    }
                    probe = probe.saturating_mul(4);
                }
            };

            // 3. Warmup
            for _ in 0..warmup {
                for _ in 0..batch_size {
                    let r = execute_workload(
                        black_box(&workload),
                        profile,
                        black_box(initial_state),
                        &dispatcher,
                    )
                    .unwrap();
                    black_box(r);
                }
            }

            // 4. Measurement iterations
            let mut wall_ns = Vec::with_capacity(iterations);
            let mut ns_per_op = Vec::with_capacity(iterations);
            let (cpu_before, _) = process_cpu_ns_and_peak_rss();
            let mut total_allocs: u64 = 0;

            for _ in 0..iterations {
                let t0 = Instant::now();
                for _ in 0..batch_size {
                    let r = execute_workload(
                        black_box(&workload),
                        profile,
                        black_box(initial_state),
                        &dispatcher,
                    )
                    .unwrap();
                    total_allocs += r.allocation_count;
                    black_box(r);
                }
                let dt = t0.elapsed().as_nanos();
                wall_ns.push(dt);
                ns_per_op.push(dt as f64 / batch_size as f64);
            }

            let (cpu_after, peak_rss_bytes) = process_cpu_ns_and_peak_rss();
            let total_cpu_ns = cpu_after.saturating_sub(cpu_before);
            let med = median_f64(&ns_per_op);
            let p95 = p95_f64(&ns_per_op);

            println!(
                "{{\"workload\":\"{}\",\"profile\":\"{}\",\"initial_state\":{},\"warmup\":{},\"iterations\":{},\"batch_size\":{},\"min_kernel_ms\":{},\"median_ns_per_op\":{:.3},\"p95_ns_per_op\":{:.3},\"wall_ns\":{},\"ns_per_op\":{},\"total_cpu_ns\":{},\"peak_rss_bytes\":{},\"total_allocations\":{},\"zero_counters\":{{\"revalidation\":{},\"recompile\":{},\"ir_hashing\":{},\"heap_allocation\":{}}},\"observation\":{}}}",
                workload,
                profile.as_str(),
                initial_state,
                warmup,
                iterations,
                batch_size,
                min_kernel_ms,
                med,
                p95,
                json_u128_array(&wall_ns),
                json_f64_array(&ns_per_op),
                total_cpu_ns,
                peak_rss_bytes,
                total_allocs,
                dispatcher.revalidation_count,
                dispatcher.recompile_count,
                dispatcher.ir_hashing_count,
                dispatcher.warm_heap_allocations,
                format_obs(&ref_obs),
            );
        }
        other => {
            eprintln!("ERROR: unknown subcommand {other}");
            process::exit(2);
        }
    }
}
