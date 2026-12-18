use std::{cell::RefCell, ops::Deref};

use super::{BULK_CHUNK, CHUNK};

// Keep at most one small and one bulk allocation per worker, never per idle socket.
thread_local! {
    static SPARE: RefCell<[Vec<u8>; 2]> = const { RefCell::new([Vec::new(), Vec::new()]) };
}

pub(super) struct Buffer(Vec<u8>);

impl Buffer {
    pub(super) fn copy(bytes: &[u8]) -> Self {
        if bytes.len() <= CHUNK / 2 {
            return Self(bytes.to_vec());
        }
        // Round only to units already covered by this write's semaphore permit.
        let capacity = bytes.len().next_multiple_of(CHUNK);
        let mut data = SPARE.with_borrow_mut(|slots| {
            let slot = &mut slots[usize::from(capacity > CHUNK)];
            if slot.capacity() == capacity {
                std::mem::take(slot)
            } else {
                Vec::with_capacity(capacity)
            }
        });
        data.extend_from_slice(bytes);
        Self(data)
    }
}

#[cfg(target_os = "linux")]
impl From<Box<[u8]>> for Buffer {
    fn from(data: Box<[u8]>) -> Self {
        Self(data.into_vec())
    }
}

impl Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        let capacity = self.0.capacity();
        if (CHUNK..=BULK_CHUNK).contains(&capacity) {
            let _ = SPARE.try_with(|slots| {
                self.0.clear();
                slots.borrow_mut()[usize::from(capacity > CHUNK)] = std::mem::take(&mut self.0);
            });
        }
    }
}
