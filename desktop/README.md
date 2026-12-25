# movv desktop app

One app for macOS, Windows and Linux, built with Tauri 2 on top of the movv core
(`../src`). All security decisions live in the core; this folder is the UI.

- `ui/`: the interface (plain HTML, CSS and JS, no outside scripts or fonts)
- `src-tauri/`: the Rust side: app commands, window, strict content security policy

## Run it on your Mac

```sh
xcode-select --install                                          # once
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh  # once
# Node.js 18+ from https://nodejs.org (once)

cd desktop
npm install
npm run dev        # opens the app
npm run build      # makes movv.app and a .dmg in ../target/release/bundle/
```

On Windows, install the Visual Studio C++ build tools, Rust and Node, then run the same
commands; the build makes an .msi and an .exe installer. On Linux, install
`libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev`, then run the same commands.

To build all three at once, push the project to GitHub and run the **desktop**
workflow from the Actions tab (`.github/workflows/desktop.yml`).

Unsigned builds show a warning the first time you open them (macOS: right-click → Open;
Windows: More info → Run anyway). For sharing with family, sign the app: see the
comments in the workflow file.

## Security

- Content Security Policy allows only the app's own files: no remote scripts, fonts or images.
- The window can call only movv's own commands plus the open/save file dialogs.
- Text from other devices (names, file names) is always shown as text, never as HTML.
- The vault locks after 15 minutes without activity, or with **Lock now**.
