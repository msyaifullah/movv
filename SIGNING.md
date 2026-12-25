# Signed installers

Unsigned apps work, but macOS and Windows warn people before opening them. For sharing
movv with family, sign the installers. The GitHub workflow (`.github/workflows/desktop.yml`)
signs automatically once you add the secrets below. Until then, it builds unsigned installers.

Add secrets at **GitHub → your repository → Settings → Secrets and variables → Actions →
New repository secret**. Then run **Actions → desktop → Run workflow**.

Never commit certificates or passwords to the repository.

---

## macOS: sign and notarize

You need an [Apple Developer Program](https://developer.apple.com/programs/) membership
(99 USD a year). Signing proves the app comes from you; notarization lets Apple scan it so
Gatekeeper opens it without a warning.

1. **Create the certificate.** On your Mac, open Xcode → Settings → Accounts → your team →
   Manage Certificates → **+** → **Developer ID Application**.
   (Or at developer.apple.com → Certificates → **+** → Developer ID Application.)
2. **Export it.** Open Keychain Access → My Certificates → right-click
   "Developer ID Application: Your Name (TEAMID)" → Export → save as `movv.p12` with a password.
3. **Turn it into text** for GitHub:

   ```sh
   base64 -i movv.p12 | pbcopy
   ```

4. **Make an app-specific password** at [appleid.apple.com](https://appleid.apple.com) →
   Sign-In and Security → App-Specific Passwords. It's used only for notarization.
5. **Find your Team ID** at developer.apple.com → Membership details (10 characters).
6. **Add these secrets:**

   | Secret | Value |
   |---|---|
   | `APPLE_CERTIFICATE` | the base64 text from step 3 |
   | `APPLE_CERTIFICATE_PASSWORD` | the password you set when exporting the .p12 |
   | `APPLE_SIGNING_IDENTITY` | `Developer ID Application: Your Name (TEAMID)`, exactly as in Keychain |
   | `APPLE_ID` | your Apple ID email |
   | `APPLE_PASSWORD` | the app-specific password from step 4 |
   | `APPLE_TEAM_ID` | your Team ID |

The workflow builds separate apps for Apple Silicon and Intel Macs, signs each with the
hardened runtime, notarizes it, and checks the signature.

**Check a downloaded app yourself:**

```sh
codesign --verify --deep --strict --verbose=2 /Applications/movv.app
spctl --assess --type execute --verbose=4 /Applications/movv.app   # "accepted, source=Notarized Developer ID"
```

### Enabling Touch ID unlock (optional)

Touch ID unlock keeps a key in the macOS **data-protection keychain**. Apple only lets an app use
it if the app is signed with your Developer ID **and** carries a provisioning profile that
authorises its keychain access. Without these, movv reports that Touch ID isn't available, and
the password works as usual. These steps aren't automated in the workflow yet, and Touch ID
hasn't been tested on a signed build yet. Please report what you find.

1. At developer.apple.com → Identifiers → **+** → App IDs → App: register the bundle ID
   `app.movv.desktop` (no extra capabilities are needed).
2. Profiles → **+** → **Developer ID** (under Distribution, macOS) → choose that App ID and your
   Developer ID certificate → download `movv.provisionprofile`.
3. Create `desktop/src-tauri/Entitlements.plist` (replace `TEAMID`):

   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
   <plist version="1.0"><dict>
     <key>com.apple.application-identifier</key><string>TEAMID.app.movv.desktop</string>
     <key>com.apple.developer.team-identifier</key><string>TEAMID</string>
     <key>keychain-access-groups</key><array><string>TEAMID.app.movv.desktop</string></array>
   </dict></plist>
   ```

4. In `desktop/src-tauri/tauri.conf.json`, under `bundle.macOS`, add
   `"entitlements": "Entitlements.plist"` and
   `"files": { "embedded.provisionprofile": "movv.provisionprofile" }`,
   and put the profile next to `tauri.conf.json`.
5. Build and sign as above, then check:

   ```sh
   codesign -d --entitlements - /Applications/movv.app   # shows the three entitlements
   ```

   In movv: **Settings → Security → Unlock with Touch ID → Turn on**.

Don't add these entitlements to ad-hoc (test) builds: macOS can refuse to launch an app whose
restricted entitlements aren't backed by a matching profile.

---

## Windows: sign the installer

You need a code-signing certificate in a `.pfx` file, from a certificate authority such as
DigiCert, Sectigo or SSL.com (an "OV" code-signing certificate). Without one, Windows
SmartScreen shows "Windows protected your PC" until enough people have installed the app.

1. **Export the certificate** with its private key as `movv.pfx`, protected by a password.
2. **Turn it into text** (PowerShell):

   ```powershell
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("movv.pfx")) | Set-Clipboard
   ```

3. **Add these secrets:**

   | Secret | Value |
   |---|---|
   | `WINDOWS_CERTIFICATE` | the base64 text from step 2 |
   | `WINDOWS_CERTIFICATE_PASSWORD` | the .pfx password |

The workflow imports the certificate on the build machine and signs both the `.msi` and the
`-setup.exe` with SHA-256 and a timestamp, so the signature stays valid after the certificate expires.

Certificates stored on a hardware token (most "EV" certificates, and all certificates issued
since June 2023 under the new CA/Browser Forum rules) can't be exported as a `.pfx`. For those,
use your provider's cloud signing service, or
[Azure Trusted Signing](https://learn.microsoft.com/azure/trusted-signing/), and replace the
"Windows signing" step with their signing tool. Tauri's `bundle.windows.signCommand` setting
can call it for you.

**Check a downloaded installer yourself** (PowerShell):

```powershell
Get-AuthenticodeSignature .\movv_0.1.0_x64-setup.exe | Format-List Status, SignerCertificate
```

---

## Linux, and checking any download

Linux packages aren't signed this way. Every build publishes a `SHA256SUMS-<system>.txt`
file with the release. Compare it with the file you downloaded:

```sh
shasum -a 256 movv_0.1.0_amd64.deb        # macOS / Linux
Get-FileHash .\movv_0.1.0_x64-setup.exe   # Windows
```

Only share installers from your own GitHub releases, so family members know where they came from.
