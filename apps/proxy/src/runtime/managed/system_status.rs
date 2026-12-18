use std::path::{Path, PathBuf};

use anyhow::Result;
use panel_adapters::{MachineStatus, Usage};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[derive(Clone, Copy)]
struct Cpu {
    total: u64,
    idle: u64,
}

struct Sample {
    cpu: Cpu,
    mem: Usage,
    swap: Option<Usage>,
    disk: Option<Usage>,
}

pub(super) struct Sampler {
    path: PathBuf,
    previous: Option<Cpu>,
}

impl Sampler {
    pub(super) fn new(config: &Path) -> Self {
        let path = config
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_owned();
        Self {
            path,
            previous: None,
        }
    }

    pub(super) async fn sample(&mut self) -> Result<MachineStatus> {
        let path = self.path.clone();
        let sample = tokio::task::spawn_blocking(move || collect(&path)).await??;
        let (total, idle) =
            self.previous
                .replace(sample.cpu)
                .map_or((sample.cpu.total, sample.cpu.idle), |old| {
                    (
                        sample.cpu.total.saturating_sub(old.total),
                        sample.cpu.idle.saturating_sub(old.idle),
                    )
                });
        let cpu = if total == 0 {
            0.0
        } else {
            100.0 * (total.saturating_sub(idle) as f64 / total as f64)
        };
        Ok(MachineStatus {
            cpu,
            mem: sample.mem,
            swap: sample.swap,
            disk: sample.disk,
        })
    }
}

fn collect(path: &Path) -> Result<Sample> {
    #[cfg(target_os = "linux")]
    return linux::collect(path);
    #[cfg(windows)]
    return windows::collect(path);
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = path;
        anyhow::bail!("machine status collection is available on Linux and Windows")
    }
}

fn usage(total: u64, free: u64) -> Usage {
    Usage {
        total,
        used: total.saturating_sub(free),
    }
}
