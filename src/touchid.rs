//! Optional Touch ID unlock (macOS only).
//!
//! A random 256-bit "Touch ID key" is kept in the macOS data-protection keychain with access
//! control `BiometryCurrentSet` and `WhenPasscodeSetThisDeviceOnly`:
//! - reading it needs a Touch ID match on this Mac, every time;
//! - it is never synced to iCloud or included in backups restored to another Mac;
//! - it is destroyed by macOS if fingerprints are added or removed, or the Mac's passcode is
//!   turned off. Then the password unlocks as before and Touch ID can be turned on again.
//!
//! The keychain item only unwraps the vault's data key (stored wrapped in vault.json with
//! XChaCha20-Poly1305), so the keychain item alone, without the vault files, opens nothing.
//! The password always keeps working.
//!
//! The data-protection keychain is only available to apps signed with a Developer ID and an
//! embedded provisioning profile that grants `keychain-access-groups` (see SIGNING.md). Test
//! builds are ad-hoc signed, so there this reports that Touch ID isn't available.

use anyhow::Result;
use zeroize::Zeroizing;

pub const SERVICE: &str = "app.movv.touchid";

/// Whether this build can try Touch ID at all (macOS only).
pub fn supported() -> bool {
    cfg!(target_os = "macos")
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use anyhow::{anyhow, bail};
    use security_framework::access_control::{ProtectionMode, SecAccessControl};
    use security_framework::passwords::{delete_generic_password_options, generic_password, set_generic_password_options};
    use security_framework::passwords_options::{AccessControlOptions, PasswordOptions};

    const MISSING_ENTITLEMENT: i32 = -34018;
    const USER_CANCELED: i32 = -128;
    const NOT_FOUND: i32 = -25300;
    const AUTH_FAILED: i32 = -25293;

    fn opts(account: &str) -> PasswordOptions {
        let mut o = PasswordOptions::new_generic_password(SERVICE, account);
        o.use_protected_keychain();
        o.set_access_synchronized(Some(false));
        o
    }

    fn explain(e: security_framework::base::Error) -> anyhow::Error {
        match e.code() {
            MISSING_ENTITLEMENT => anyhow!("Touch ID unlock needs a signed copy of movv. This build is a test build; use your password."),
            USER_CANCELED => anyhow!("Touch ID was canceled."),
            NOT_FOUND => anyhow!("Touch ID unlock is no longer set up on this Mac (fingerprints may have changed). Use your password, then turn it on again."),
            AUTH_FAILED => anyhow!("Touch ID didn't match."),
            c => anyhow!("Touch ID failed (error {c})."),
        }
    }

    pub fn store(account: &str, key: &[u8]) -> Result<()> {
        let _ = delete_generic_password_options(opts(account));
        let ac = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
            AccessControlOptions::BIOMETRY_CURRENT_SET.bits(),
        )
        .map_err(explain)?;
        let mut o = opts(account);
        o.set_access_control(ac);
        o.set_label("movv Touch ID unlock");
        set_generic_password_options(key, o).map_err(explain)
    }

    pub fn load(account: &str) -> Result<Zeroizing<Vec<u8>>> {
        let v = generic_password(opts(account)).map_err(explain)?;
        let v = Zeroizing::new(v);
        if v.len() != 32 {
            bail!("the Touch ID key in the keychain is damaged; use your password");
        }
        Ok(v)
    }

    pub fn remove(account: &str) -> Result<()> {
        match delete_generic_password_options(opts(account)) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == NOT_FOUND => Ok(()),
            Err(e) => Err(explain(e)),
        }
    }
}

/// Stand-in used by the tests on other systems, so the vault side can be tested everywhere.
#[cfg(all(not(target_os = "macos"), test))]
mod imp {
    use super::*;
    use anyhow::anyhow;
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static STORE: RefCell<HashMap<String, Vec<u8>>> = RefCell::new(HashMap::new());
    }

    pub fn store(account: &str, key: &[u8]) -> Result<()> {
        STORE.with(|s| s.borrow_mut().insert(account.into(), key.to_vec()));
        Ok(())
    }

    pub fn load(account: &str) -> Result<Zeroizing<Vec<u8>>> {
        STORE.with(|s| s.borrow().get(account).cloned().map(Zeroizing::new)).ok_or_else(|| anyhow!("Touch ID unlock is no longer set up"))
    }

    pub fn remove(account: &str) -> Result<()> {
        STORE.with(|s| s.borrow_mut().remove(account));
        Ok(())
    }

    /// Simulate macOS dropping the item (fingerprints changed).
    pub fn forget_all() {
        STORE.with(|s| s.borrow_mut().clear());
    }
}

#[cfg(all(not(target_os = "macos"), not(test)))]
mod imp {
    use super::*;
    use anyhow::bail;

    pub fn store(_: &str, _: &[u8]) -> Result<()> {
        bail!("Touch ID unlock is only available on macOS")
    }

    pub fn load(_: &str) -> Result<Zeroizing<Vec<u8>>> {
        bail!("Touch ID unlock is only available on macOS")
    }

    pub fn remove(_: &str) -> Result<()> {
        Ok(())
    }
}

pub(crate) use imp::*;
