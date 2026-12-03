use std::ffi::OsString;
use std::sync::{Mutex, MutexGuard};

static COLORFGBG_LOCK: Mutex<()> = Mutex::new(());

pub struct ColorfgbgGuard {
    previous: Option<OsString>,
    _lock: MutexGuard<'static, ()>,
}

impl ColorfgbgGuard {
    pub fn new() -> Self {
        let lock = COLORFGBG_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        Self {
            previous: std::env::var_os("COLORFGBG"),
            _lock: lock,
        }
    }
}

impl Drop for ColorfgbgGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var("COLORFGBG", value),
            None => std::env::remove_var("COLORFGBG"),
        }
    }
}
