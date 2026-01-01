# don

`don` is a Windows-first `sudo` alternative: it elevates a command (or opens an elevated shell) while keeping you in the same terminal session.

This repository contains an experimental Rust implementation that focuses on:

- Running elevated commands without spawning a separate visible console window.
- Preserving stdout/stderr and (optionally) stdin for interactive programs.
- Working well from PowerShell, Windows Terminal, and `cmd.exe`.

## Requirements

- Windows (this project uses Windows APIs).
- Rust toolchain (to build from source).

For best interactive terminal compatibility, use `--vt` (requires Windows 10+ with ConPTY support).

## Install

### Build from source

```powershell
cargo build --release
```

The binary will be at:

- `target\release\don.exe`

Put it on your `PATH`, for example:

```powershell
$bin = "$HOME\bin"
New-Item -ItemType Directory -Force -Path $bin | Out-Null
Copy-Item .\target\release\don.exe $bin\don.exe
$env:Path += ";$bin"
```

## Usage

### Run a command elevated

```powershell
don <command> [args...]
```

Examples:

```powershell
don whoami /all
don reg add "HKLM\Software\MyApp" /v Enabled /t REG_DWORD /d 1 /f
don sc.exe query type= service state= all
don powershell -NoProfile -Command "Get-ChildItem $env:SystemRoot\System32\drivers\etc\hosts"
```

### Open an elevated shell

```powershell
don
```

With no arguments, `don` opens an elevated interactive shell. It tries to pick a sensible shell based on the parent process:

- `pwsh.exe` → opens elevated PowerShell (pwsh)
- `powershell.exe` → opens elevated Windows PowerShell
- `cmd.exe` → opens elevated cmd
- otherwise → attempts to elevate the parent program name

### Prefer full terminal support (ConPTY)

Some terminal applications (full-screen TUIs, programs that use VT sequences heavily, etc.) work better using ConPTY mode:

```powershell
don --vt <command> [args...]
```

Examples:

```powershell
don --vt cmd /c "dir /a"
don --vt powershell -NoProfile
```

### Show elevation status

```powershell
don --status
```

### Help

```powershell
don --help
don -h
```

## Exit codes

- If the elevated command starts successfully, `don` exits with the elevated process exit code.
- If elevation is denied/canceled (for example, UAC prompt dismissed), `don` returns a non-zero exit code.

## How it works (high level)

`don` supports multiple strategies depending on what you run:

- If the current process is already elevated, `don` runs the target command directly.
- Otherwise, it launches a short-lived elevated helper process (via the Windows “runas” verb) that can:
  - Start a command elevated, or
  - Switch the primary token of a newly created suspended process, so the command runs elevated while staying attached to the original console session.
- For interactive I/O, `don` can bridge stdin/stdout/stderr through named pipes; with `--vt`, it uses ConPTY for better terminal behavior.

This is intended to feel closer to `sudo` on Unix: you type a command, you get elevated output inline, and the exit code flows back to your shell.

## Shell integration

### PowerShell

Create an alias for the current session:

```powershell
Set-Alias sudo don
```

Or make it persistent by adding it to your PowerShell profile (`$PROFILE`):

```powershell
Add-Content -Path $PROFILE -Value "Set-Alias sudo don"
```

### cmd.exe

Create a simple DOSKEY macro:

```bat
doskey sudo=don $*
```

To persist DOSKEY macros you can place them in a script and load it from your shell startup.

## Troubleshooting

- Interactive apps behave strangely: use `don --vt ...`.
- The UAC prompt appears every time: this implementation does not keep a long-running service; elevation is done per invocation.
- Access denied when touching protected resources: verify you are using a command that actually requests admin privileges, and check `don --status` after elevation.
- Antivirus/EDR flags the binary: this project uses low-level Windows APIs for token manipulation and console/ConPTY integration. Build from source and review the code if you are operating in a restricted environment.

## Advanced / internal modes

`don` includes internal “service” and “client” flags used to implement elevation and I/O bridging:

- `--service ...` starts an elevated helper instance (not meant to be typed manually).
- `--client ...` connects to a helper instance (not meant to be typed manually).

They are surfaced by `--help` mainly for development and debugging.

## Development

### Build

```powershell
cargo build
```

### Run from source

```powershell
cargo run -- --help
```

### Lint / format / test

```powershell
cargo fmt
cargo clippy --all-targets --all-features
cargo test
```
