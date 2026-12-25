//! movv core: encrypted vault, pairing, trusted transfers and audit log.
//! Used by the `movv` command-line tool and the desktop app.

pub mod crypto;
pub mod net;
pub mod touchid;
pub mod vault;

/// Keep secrets in memory out of crash files: turn off core dumps for this process and, on
/// Linux, stop other processes of the same user from attaching a debugger to read memory.
/// Call once at startup. Best effort: failures are ignored.
pub fn harden_process() {
    #[cfg(unix)]
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

#[cfg(all(test, unix))]
mod tests {
    #[test]
    fn core_dumps_are_off_after_hardening() {
        super::harden_process();
        let mut r = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) }, 0);
        assert_eq!((r.rlim_cur, r.rlim_max), (0, 0));
    }
}
