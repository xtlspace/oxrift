use std::{ffi::CString, fs, mem::MaybeUninit, os::unix::ffi::OsStrExt, path::Path};

use anyhow::{Context, Result};

use super::{Cpu, Sample, Usage, usage};

pub(super) fn collect(path: &Path) -> Result<Sample> {
    let stat = fs::read_to_string("/proc/stat")?;
    let mut cpu = stat
        .lines()
        .next()
        .context("missing /proc/stat CPU counters")?
        .split_whitespace();
    anyhow::ensure!(cpu.next() == Some("cpu"), "invalid /proc/stat CPU counters");
    let counters = cpu
        .take(8)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()?;
    let idle = counters
        .get(3)
        .context("missing /proc/stat CPU idle counter")?
        + counters.get(4).copied().unwrap_or(0);
    let cpu = Cpu {
        total: counters.iter().sum(),
        idle,
    };
    let memory = fs::read_to_string("/proc/meminfo")?;
    let bytes = |key: &str| -> Option<u64> {
        let value = memory
            .lines()
            .find_map(|line| line.strip_prefix(key))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?;
        value.checked_mul(1024)
    };
    let mem = usage(
        bytes("MemTotal:").context("missing MemTotal")?,
        bytes("MemAvailable:")
            .or_else(|| bytes("MemFree:"))
            .context("missing available memory")?,
    );
    let swap = bytes("SwapTotal:")
        .zip(bytes("SwapFree:"))
        .map(|(total, free)| usage(total, free));
    Ok(Sample {
        cpu,
        mem,
        swap,
        disk: disk(path),
    })
}

fn disk(path: &Path) -> Option<Usage> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stats = MaybeUninit::<libc::statvfs>::uninit();
    // statvfs initializes the structure on success.
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    let stats = unsafe { stats.assume_init() };
    Some(usage(
        stats.f_blocks.saturating_mul(stats.f_frsize),
        stats.f_bfree.saturating_mul(stats.f_frsize),
    ))
}
