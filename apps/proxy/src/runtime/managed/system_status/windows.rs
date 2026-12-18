use std::{io, os::windows::ffi::OsStrExt, path::Path, ptr};

use anyhow::Result;
use windows_sys::Win32::{
    Foundation::FILETIME,
    Storage::FileSystem::GetDiskFreeSpaceExW,
    System::{
        SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
        Threading::GetSystemTimes,
    },
};

use super::{Cpu, Sample, Usage, usage};

pub(super) fn collect(path: &Path) -> Result<Sample> {
    let (mut idle, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let ticks =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    let cpu = Cpu {
        total: ticks(kernel) + ticks(user),
        idle: ticks(idle),
    };
    let mut memory = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut memory) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mem = usage(memory.ullTotalPhys, memory.ullAvailPhys);
    Ok(Sample {
        cpu,
        mem,
        swap: None,
        disk: disk(path),
    })
}

fn disk(path: &Path) -> Option<Usage> {
    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let (mut total, mut free) = (0, 0);
    if unsafe { GetDiskFreeSpaceExW(path.as_ptr(), ptr::null_mut(), &mut total, &mut free) } == 0 {
        return None;
    }
    Some(usage(total, free))
}
