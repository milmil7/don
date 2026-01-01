use std::env;
use std::io::{Read, Write, BufRead};
use std::os::windows::io::FromRawHandle;
use std::process::{Command, Stdio};
use uuid::Uuid;
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, DuplicateTokenEx,
    SECURITY_IMPERSONATION_LEVEL, SetKernelObjectSecurity, DACL_SECURITY_INFORMATION, TOKEN_TYPE,
    TokenPrimary, PSECURITY_DESCRIPTOR,
};
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT, CreatePipe};
use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, WaitForSingleObject, INFINITE, CreateProcessW, GetCurrentProcessId,
    PROCESS_INFORMATION, STARTUPINFOW, STARTUPINFOEXW, ResumeThread, PROCESS_ACCESS_RIGHTS, PROCESS_QUERY_INFORMATION,
    PROCESS_SET_INFORMATION, PROCESS_CREATION_FLAGS, CREATE_SUSPENDED, InitializeProcThreadAttributeList,
    UpdateProcThreadAttribute, LPPROC_THREAD_ATTRIBUTE_LIST, EXTENDED_STARTUPINFO_PRESENT, CREATE_UNICODE_ENVIRONMENT,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, TerminateProcess,
};
use windows::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW, SEE_MASK_NOCLOSEPROCESS};
use windows::Win32::System::Console::{AttachConsole, FreeConsole, CreatePseudoConsole, ClosePseudoConsole, HPCON, COORD};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use std::ffi::c_void;
use std::collections::{HashMap, HashSet};

#[repr(C)]
struct PROCESS_ACCESS_TOKEN_R {
    Token: HANDLE,
    Thread: HANDLE,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtSetInformationProcess(
        ProcessHandle: HANDLE,
        ProcessInformationClass: u32,
        ProcessInformation: *mut PROCESS_ACCESS_TOKEN_R,
        ProcessInformationLength: u32,
    ) -> i32;
}

fn is_elevated() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

#[derive(Clone)]
struct InteractiveProgram {
    file: String,
    args: Vec<String>,
}

fn u16z_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn invoker_program_name() -> Option<String> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        if snapshot.is_invalid() {
            return None;
        }

        let mut parents: HashMap<u32, u32> = HashMap::new();
        let mut names: HashMap<u32, String> = HashMap::new();
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry).is_ok();
        while ok {
            parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);
            names.insert(entry.th32ProcessID, u16z_to_string(&entry.szExeFile));
            ok = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);

        let skip: HashSet<&'static str> = HashSet::from(["cargo.exe", "rust.exe", "rustc.exe"]);

        let mut pid = GetCurrentProcessId();
        for _ in 0..10 {
            let parent = match parents.get(&pid).copied() {
                Some(p) if p != 0 => p,
                _ => break,
            };
            let name = names.get(&parent)?.to_ascii_lowercase();
            if skip.contains(name.as_str()) {
                pid = parent;
                continue;
            }
            return Some(name);
        }
        None
    }
}

fn interactive_program() -> InteractiveProgram {
    let invoker = invoker_program_name();
    if let Some(name) = invoker {
        if name == "pwsh.exe" {
            return InteractiveProgram {
                file: "pwsh.exe".to_string(),
                args: vec!["-NoLogo".to_string(), "-NoExit".to_string()],
            };
        }
        if name == "powershell.exe" {
            return InteractiveProgram {
                file: "powershell.exe".to_string(),
                args: vec!["-NoLogo".to_string(), "-NoExit".to_string()],
            };
        }
        if name == "cmd.exe" {
            return InteractiveProgram { file: "cmd.exe".to_string(), args: vec!["/k".to_string()] };
        }
        return InteractiveProgram { file: name, args: Vec::new() };
    }

    if env::var_os("PROMPT").is_some() {
        return InteractiveProgram { file: "cmd.exe".to_string(), args: vec!["/k".to_string()] };
    }
    InteractiveProgram {
        file: "powershell.exe".to_string(),
        args: vec!["-NoLogo".to_string(), "-NoExit".to_string()],
    }
}

fn run_direct(args: &[String]) -> i32 {
    if args.is_empty() {
        let p = interactive_program();
        let status = Command::new(&p.file).args(&p.args).status();
        return status.map(|s| s.code().unwrap_or(1)).unwrap_or(1);
    }
    let status = Command::new(&args[0]).args(&args[1..]).status();
    status.map(|s| s.code().unwrap_or(1)).unwrap_or(1)
}

fn quote_arg(arg: &str) -> String {
    if arg.contains(' ') || arg.contains('\t') || arg.contains('"') {
        let escaped = arg.replace('"', r#"\""#);
        format!("\"{}\"", escaped)
    } else {
        arg.to_string()
    }
}

fn elevate_and_run(args: &[String]) -> i32 {
    let (file, params) = if args.is_empty() {
        ("cmd.exe".to_string(), "/k".to_string())
    } else {
        let joined = args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
        ("cmd.exe".to_string(), format!("/c {}", joined))
    };

    let mut file_w: Vec<u16> = file.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei = SHELLEXECUTEINFOW::default();
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.hwnd = HWND(std::ptr::null_mut());
    sei.lpVerb = w!("runas");
    sei.lpFile = PCWSTR(file_w.as_mut_ptr());
    sei.lpParameters = PCWSTR(params_w.as_mut_ptr());

    unsafe {
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            let status = Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-Command")
                .arg(format!(
                    "$p = Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -PassThru; $p.WaitForExit(); exit $p.ExitCode;",
                    file, params
                ))
                .status();
            return status.map(|s| s.code().unwrap_or(1)).unwrap_or(1);
        }
        WaitForSingleObject(sei.hProcess, INFINITE);
        let mut code: u32 = 1;
        let _ = GetExitCodeProcess(sei.hProcess, &mut code);
        let _ = CloseHandle(sei.hProcess);
        code as i32
    }
}

fn elevate_runas_cmdline(cmdline: &str) -> i32 {
    let file = "cmd.exe".to_string();
    let params = if cmdline.is_empty() {
        "/k".to_string()
    } else {
        format!("/c {}", cmdline)
    };
    let mut file_w: Vec<u16> = file.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sei = SHELLEXECUTEINFOW::default();
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.hwnd = HWND(std::ptr::null_mut());
    sei.lpVerb = w!("runas");
    sei.lpFile = PCWSTR(file_w.as_mut_ptr());
    sei.lpParameters = PCWSTR(params_w.as_mut_ptr());
    unsafe {
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            let status = Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-Command")
                .arg(format!(
                    "$p = Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -PassThru; $p.WaitForExit(); exit $p.ExitCode;",
                    file, params
                ))
                .status();
            return status.map(|s| s.code().unwrap_or(1)).unwrap_or(1);
        }
        WaitForSingleObject(sei.hProcess, INFINITE);
        let mut code: u32 = 1;
        let _ = GetExitCodeProcess(sei.hProcess, &mut code);
        let _ = CloseHandle(sei.hProcess);
        code as i32
    }
}

fn elevate_runas_program(file: &str, args: &[String]) -> i32 {
    let params = args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
    let cwd = env::current_dir()
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .unwrap_or_default();

    let mut file_w: Vec<u16> = file.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
    let dir_w: Vec<u16> = cwd.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei = SHELLEXECUTEINFOW::default();
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.hwnd = HWND(std::ptr::null_mut());
    sei.lpVerb = w!("runas");
    sei.lpFile = PCWSTR(file_w.as_mut_ptr());
    sei.lpParameters = PCWSTR(params_w.as_mut_ptr());
    sei.lpDirectory = PCWSTR(dir_w.as_ptr());

    unsafe {
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            let status = Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-Command")
                .arg(format!(
                    "$p = Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -PassThru; $p.WaitForExit(); exit $p.ExitCode;",
                    file, params
                ))
                .status();
            return status.map(|s| s.code().unwrap_or(1)).unwrap_or(1);
        }
        WaitForSingleObject(sei.hProcess, INFINITE);
        let mut code: u32 = 1;
        let _ = GetExitCodeProcess(sei.hProcess, &mut code);
        let _ = CloseHandle(sei.hProcess);
        code as i32
    }
}

use std::{io::{stdout}, thread, time::Duration};
use crossterm::{
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor, Stylize},
    cursor::MoveToColumn,
};

fn type_line(text: &str, delay_ms: u64) {
    let mut out = stdout();
    for ch in text.chars() {
        print!("{}", ch);
        out.flush().ok();
        thread::sleep(Duration::from_millis(delay_ms));
    }
    println!();
}

fn print_cmd(cmd: &str, desc: &str) {
    execute!(
        stdout(),
        SetForegroundColor(Color::Cyan),
        Print("  "),
        Print(cmd),
        ResetColor,
        Print("  "),
        SetForegroundColor(Color::DarkGrey),
        Print(desc),
        ResetColor,
        Print("\n")
    ).ok();
}

pub fn print_usage() {
    let mut out = stdout();

    // Title
    execute!(
        out,
        SetForegroundColor(Color::Magenta),
        Print("\n"),
        Print("╔═════════════════════════════════╗\n"),
        Print("║ "),
        SetForegroundColor(Color::White),
        Print("don"),
        SetForegroundColor(Color::DarkGrey),
        Print(" elevate and run a command"),
        SetForegroundColor(Color::Magenta),
        Print(" ║\n"),
        Print("╚═════════════════════════════════╝\n\n"),
        ResetColor
    ).ok();

    // Subtitle
    type_line("USAGE:", 5);
    println!();

    // Commands
    print_cmd(
        "don <command> [args]",
        "Run a command elevated"
    );

    print_cmd(
        "don",
        "Open an elevated interactive shell"
    );

    println!();

    type_line("SERVICE MODES:", 4);
    println!();

    print_cmd(
        "don --service --pipe <name>",
        "Service mode (simple)"
    );

    print_cmd(
        "don --service --pipe-ctl <name> --pipe-data <name> --pipe-input <name>",
        "Service mode (piped)"
    );

    print_cmd(
        "don --service --attached --client-pid <pid> --cmd <command line>",
        "Attached elevation mode"
    );

    print_cmd(
        "don --service --vt --pipe-ctl <name> --pipe-data <name> --pipe-input <name>",
        "Service mode (VT / ConPTY)"
    );

    println!();

    type_line("CLIENT MODES:", 4);
    println!();

    print_cmd(
        "don --client --pipe <name> <cmd>",
        "Client-only mode"
    );

    print_cmd(
        "don --client-piped --pipe-ctl <name> --pipe-data <name> --pipe-input <name> <cmd>",
        "Client-only (piped)"
    );

    println!();

    type_line("SPECIAL:", 4);
    println!();

    print_cmd(
        "don --vt <command line>",
        "Run using VT / ConPTY"
    );

    print_cmd(
        "don --status",
        "Print elevation status"
    );

    // Footer
    execute!(
        stdout(),
        Print("\n"),
        SetForegroundColor(Color::DarkGrey),
        Print("Tip: "),
        SetForegroundColor(Color::White),
        Print("Use "),
        SetForegroundColor(Color::Cyan),
        Print("don --vt"),
        SetForegroundColor(Color::White),
        Print(" for full terminal support.\n\n"),
        ResetColor
    ).ok();
}

// fn print_usage() {
    
    // println!("don (rust) — elevate and run a command");
    // println!("Usage:");
    // println!("  don <command> [args]");
    // println!("  don                # opens elevated cmd");
    // println!("  don --service --pipe <name>   # service mode (simple)");
    // println!("  don --service --pipe-ctl <name> --pipe-data <name> --pipe-input <name>   # service mode (piped)");
    // println!("  don --service --attached --client-pid <pid> --cmd <command line>  # attached mode");
    // println!("  don --service --vt --pipe-ctl <name> --pipe-data <name> --pipe-input <name>  # service mode (VT/ConPTY)");
    // println!("  don --client --pipe <name> <cmd>  # client only");
    // println!("  don --client-piped --pipe-ctl <name> --pipe-data <name> --pipe-input <name> <cmd>  # client only (piped)");
    // println!("  don --vt <command line>  # run using VT/ConPTY mode");
    // println!("  don --status       # prints elevation status");
// }

fn pipe_name() -> String {
    let id = Uuid::new_v4();
    format!(r"\\.\pipe\don-rs-{}", id)
}

fn service_main_piped(pipe_ctl: &str, pipe_data: &str) -> i32 {
    unsafe {
        const PIPE_ACCESS_DUPLEX_CONST: u32 = 0x00000003;
        let data_w = to_wide(pipe_data);
        let h_data = CreateNamedPipeW(
            PCWSTR(data_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h_data.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h_data, Some(std::ptr::null_mut()));
        let data_file = std::fs::File::from_raw_handle(h_data.0);

        let ctl_w = to_wide(pipe_ctl);
        let h_ctl = CreateNamedPipeW(
            PCWSTR(ctl_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            8 * 1024,
            8 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h_ctl.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h_ctl, Some(std::ptr::null_mut()));
        let ctl_file = std::fs::File::from_raw_handle(h_ctl.0);
        let mut ctl_reader = std::io::BufReader::new(ctl_file);

        let mut cmdline = String::new();
        if ctl_reader.read_line(&mut cmdline).is_err() {
            return 1;
        }
        let cmdline = cmdline.trim_end_matches('\n').trim_end_matches('\r').to_string();

        let out1 = match data_file.try_clone() {
            Ok(f) => f,
            Err(_) => return 1,
        };
        let out2 = match data_file.try_clone() {
            Ok(f) => f,
            Err(_) => return 1,
        };

        let status = if cmdline.is_empty() {
            Command::new("cmd.exe")
                .arg("/k")
                .stdin(Stdio::null())
                .stdout(Stdio::from(out1))
                .stderr(Stdio::from(out2))
                .status()
        } else {
            Command::new("cmd.exe")
                .arg("/c")
                .arg(cmdline)
                .stdin(Stdio::null())
                .stdout(Stdio::from(out1))
                .stderr(Stdio::from(out2))
                .status()
        };
        let code = status.map(|s| s.code().unwrap_or(1)).unwrap_or(1);

        let mut ctl_file2 = ctl_reader.into_inner();
        let _ = ctl_file2.write_all(format!("{}\n", code).as_bytes());
        let _ = ctl_file2.flush();
        code
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn launch_service_and_send_piped(cmdline: &str) -> i32 {
    let pipe_ctl = pipe_name();
    let pipe_data = pipe_name();

    let exe = env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("rust.exe"));
    let exe_str = exe.display().to_string();
    let args = format!("--service --pipe-ctl {} --pipe-data {}", pipe_ctl, pipe_data);
    let mut file_w: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut sei = SHELLEXECUTEINFOW::default();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = HWND(std::ptr::null_mut());
        sei.lpVerb = w!("runas");
        sei.lpFile = PCWSTR(file_w.as_mut_ptr());
        sei.lpParameters = PCWSTR(params_w.as_mut_ptr());
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            let _ = Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-Command")
                .arg(format!(
                    "Start-Process -Verb RunAs -FilePath '{}' -ArgumentList '{}'",
                    exe_str, args
                ))
                .status();
        }
    }

    // Stream data pipe to current stdout
    let pipe_data_clone = pipe_data.clone();
    let t = std::thread::spawn(move || {
        for _ in 0..200 {
            match std::fs::OpenOptions::new().read(true).open(&pipe_data_clone) {
                Ok(f) => {
                    let mut reader = std::io::BufReader::new(f);
                    let mut out = std::io::stdout();
                    let mut lock = out.lock();
                    let _ = std::io::copy(&mut reader, &mut lock);
                    let _ = lock.flush();
                    return;
                }
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    });

    // Control pipe: send command, read exit code
    let mut tries = 0;
    let exit_code: i32;
    loop {
        let opened = std::fs::OpenOptions::new().read(true).write(true).open(&pipe_ctl);
        match opened {
            Ok(mut f) => {
                let _ = f.write_all(format!("{}\n", cmdline).as_bytes());
                let _ = f.flush();
                let mut r = std::io::BufReader::new(f);
                let mut s = String::new();
                let _ = r.read_line(&mut s);
                exit_code = s.trim().parse::<i32>().unwrap_or(1);
                break;
            }
            Err(_) => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
                if tries > 200 {
                    return 1;
                }
            }
        }
    }
    let _ = t.join();
    exit_code
}

fn launch_service_attached(cmdline: &str) -> i32 {
    let exe = env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("rust.exe"));
    let exe_str = exe.display().to_string();
    let pid = std::process::id();
    let args = format!("--service --attached --client-pid {} --cmd {}", pid, cmdline);
    let mut file_w: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut sei = SHELLEXECUTEINFOW::default();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = HWND(std::ptr::null_mut());
        sei.lpVerb = w!("runas");
        sei.lpFile = PCWSTR(file_w.as_mut_ptr());
        sei.lpParameters = PCWSTR(params_w.as_mut_ptr());
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            let _ = Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-Command")
                .arg(format!(
                    "Start-Process -Verb RunAs -FilePath '{}' -ArgumentList '{}'",
                    exe_str, args
                ))
                .status();
            return 0;
        }
        WaitForSingleObject(sei.hProcess, INFINITE);
        let mut code: u32 = 0;
        let _ = GetExitCodeProcess(sei.hProcess, &mut code);
        let _ = CloseHandle(sei.hProcess);
        code as i32
    }
}

fn service_main_switch_token(target_pid: u32) -> i32 {
    unsafe {
        let read_control: u32 = 0x00020000;
        let write_dac: u32 = 0x00040000;
        let access = PROCESS_ACCESS_RIGHTS(
            PROCESS_SET_INFORMATION.0 | PROCESS_QUERY_INFORMATION.0 | read_control | write_dac,
        );
        let h_process = match windows::Win32::System::Threading::OpenProcess(access, true, target_pid) {
            Ok(h) => h,
            Err(_) => return 1,
        };
        if h_process.is_invalid() {
            return 1;
        }
        let mut sd_ptr: PSECURITY_DESCRIPTOR = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        let mut sd_size: u32 = 0;
        let ok_sd = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:(D;;GAFAWD;;;S-1-1-0)S:(ML;;NW;;;HI)"),
            1,
            std::ptr::addr_of_mut!(sd_ptr),
            Some(&mut sd_size),
        )
        .is_ok();
        if !ok_sd {
            let _ = CloseHandle(h_process);
            return 1;
        }
        let ok_set = SetKernelObjectSecurity(h_process, DACL_SECURITY_INFORMATION, sd_ptr).is_ok();
        if !ok_set {
            let _ = CloseHandle(h_process);
            let _ = LocalFree(HLOCAL(sd_ptr.0));
            return 1;
        }
        let _ = LocalFree(HLOCAL(sd_ptr.0));

        let mut h_token = HANDLE::default();
        let ok_tok = windows::Win32::System::Threading::OpenProcessToken(
            GetCurrentProcess(),
            windows::Win32::Security::TOKEN_ACCESS_MASK(
                windows::Win32::Security::TOKEN_ASSIGN_PRIMARY.0
                    | windows::Win32::Security::TOKEN_QUERY.0
                    | windows::Win32::Security::TOKEN_DUPLICATE.0,
            ),
            &mut h_token,
        )
        .is_ok();
        if !ok_tok || h_token.is_invalid() {
            let _ = CloseHandle(h_process);
            return 1;
        }

        let mut h_primary = HANDLE::default();
        let ok_dup = DuplicateTokenEx(
            h_token,
            windows::Win32::Security::TOKEN_ACCESS_MASK(
                windows::Win32::Security::TOKEN_ASSIGN_PRIMARY.0
                    | windows::Win32::Security::TOKEN_QUERY.0
                    | windows::Win32::Security::TOKEN_DUPLICATE.0,
            ),
            None,
            SECURITY_IMPERSONATION_LEVEL(2),
            TOKEN_TYPE(TokenPrimary.0),
            &mut h_primary,
        )
        .is_ok();
        let _ = CloseHandle(h_token);
        if !ok_dup || h_primary.is_invalid() {
            let _ = CloseHandle(h_process);
            return 1;
        }

        let mut pat = PROCESS_ACCESS_TOKEN_R {
            Token: h_primary,
            Thread: HANDLE(std::ptr::null_mut()),
        };
        let status = NtSetInformationProcess(
            h_process,
            9,
            &mut pat as *mut PROCESS_ACCESS_TOKEN_R,
            std::mem::size_of::<PROCESS_ACCESS_TOKEN_R>() as u32,
        );
        let _ = CloseHandle(h_primary);
        let _ = CloseHandle(h_process);
        if status < 0 {
            return 1;
        }
        0
    }
}

fn launch_service_switch_token(target_pid: u32) -> i32 {
    let exe = env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("rust.exe"));
    let exe_str = exe.display().to_string();
    let args = format!("--service --switch-token --target-pid {}", target_pid);
    let mut file_w: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut sei = SHELLEXECUTEINFOW::default();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = HWND(std::ptr::null_mut());
        sei.lpVerb = w!("runas");
        sei.lpFile = PCWSTR(file_w.as_mut_ptr());
        sei.lpParameters = PCWSTR(params_w.as_mut_ptr());
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            return 1;
        }
        WaitForSingleObject(sei.hProcess, INFINITE);
        let mut code: u32 = 1;
        let _ = GetExitCodeProcess(sei.hProcess, &mut code);
        let _ = CloseHandle(sei.hProcess);
        code as i32
    }
}

fn launch_token_switch(cmdline: &str) -> i32 {
    unsafe {
        let mut si = STARTUPINFOW::default();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi = PROCESS_INFORMATION::default();
        let c = if cmdline.is_empty() {
            "/k".to_string()
        } else {
            format!("/c {}", cmdline)
        };
        let full = format!("cmd.exe {}", c);
        let mut wide: Vec<u16> = full.encode_utf16().chain(std::iter::once(0)).collect();
        let ok = CreateProcessW(
            PCWSTR(std::ptr::null()),
            PWSTR(wide.as_mut_ptr()),
            None,
            None,
            true,
            PROCESS_CREATION_FLAGS(CREATE_SUSPENDED.0),
            None,
            PCWSTR(std::ptr::null()),
            &si,
            &mut pi,
        )
        .is_ok();
        if !ok || pi.hProcess.is_invalid() || pi.hThread.is_invalid() {
            if !pi.hThread.is_invalid() {
                let _ = CloseHandle(pi.hThread);
            }
            if !pi.hProcess.is_invalid() {
                let _ = CloseHandle(pi.hProcess);
            }
            return 1;
        }
        let target_pid = pi.dwProcessId;
        let code = launch_service_switch_token(target_pid);
        if code != 0 {
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
            return elevate_runas_cmdline(cmdline);
        }
        let _ = ResumeThread(pi.hThread);
        let _ = CloseHandle(pi.hThread);
        WaitForSingleObject(pi.hProcess, INFINITE);
        let mut exit_code: u32 = 1;
        let _ = GetExitCodeProcess(pi.hProcess, &mut exit_code);
        let _ = CloseHandle(pi.hProcess);
        exit_code as i32
    }
}

fn launch_token_switch_interactive(p: &InteractiveProgram) -> i32 {
    unsafe {
        let mut si = STARTUPINFOW::default();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi = PROCESS_INFORMATION::default();
        let full = std::iter::once(quote_arg(&p.file))
            .chain(p.args.iter().map(|a| quote_arg(a)))
            .collect::<Vec<_>>()
            .join(" ");
        let mut wide: Vec<u16> = full.encode_utf16().chain(std::iter::once(0)).collect();
        let ok = CreateProcessW(
            PCWSTR(std::ptr::null()),
            PWSTR(wide.as_mut_ptr()),
            None,
            None,
            true,
            PROCESS_CREATION_FLAGS(CREATE_SUSPENDED.0),
            None,
            PCWSTR(std::ptr::null()),
            &si,
            &mut pi,
        )
        .is_ok();
        if !ok || pi.hProcess.is_invalid() || pi.hThread.is_invalid() {
            if !pi.hThread.is_invalid() {
                let _ = CloseHandle(pi.hThread);
            }
            if !pi.hProcess.is_invalid() {
                let _ = CloseHandle(pi.hProcess);
            }
            return 1;
        }
        let target_pid = pi.dwProcessId;
        let code = launch_service_switch_token(target_pid);
        if code != 0 {
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
            return elevate_runas_program(&p.file, &p.args);
        }
        let _ = ResumeThread(pi.hThread);
        let _ = CloseHandle(pi.hThread);
        WaitForSingleObject(pi.hProcess, INFINITE);
        let mut exit_code: u32 = 1;
        let _ = GetExitCodeProcess(pi.hProcess, &mut exit_code);
        let _ = CloseHandle(pi.hProcess);
        exit_code as i32
    }
}

fn service_main_piped3(pipe_ctl: &str, pipe_data: &str, pipe_input: &str) -> i32 {
    unsafe {
        const PIPE_ACCESS_DUPLEX_CONST: u32 = 0x00000003;
        let data_w = to_wide(pipe_data);
        let h_data = CreateNamedPipeW(
            PCWSTR(data_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h_data.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h_data, Some(std::ptr::null_mut()));
        let data_file = std::fs::File::from_raw_handle(h_data.0);

        let input_w = to_wide(pipe_input);
        let h_input = CreateNamedPipeW(
            PCWSTR(input_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h_input.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h_input, Some(std::ptr::null_mut()));
        let input_file = std::fs::File::from_raw_handle(h_input.0);

        let ctl_w = to_wide(pipe_ctl);
        let h_ctl = CreateNamedPipeW(
            PCWSTR(ctl_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            8 * 1024,
            8 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h_ctl.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h_ctl, Some(std::ptr::null_mut()));
        let ctl_file = std::fs::File::from_raw_handle(h_ctl.0);
        let mut ctl_reader = std::io::BufReader::new(ctl_file);

        let mut cmdline = String::new();
        if ctl_reader.read_line(&mut cmdline).is_err() {
            return 1;
        }
        let cmdline = cmdline.trim_end_matches('\n').trim_end_matches('\r').to_string();

        let out1 = match data_file.try_clone() {
            Ok(f) => f,
            Err(_) => return 1,
        };
        let out2 = match data_file.try_clone() {
            Ok(f) => f,
            Err(_) => return 1,
        };

        let status = if cmdline.is_empty() {
            Command::new("cmd.exe")
                .arg("/k")
                .stdin(Stdio::from(input_file))
                .stdout(Stdio::from(out1))
                .stderr(Stdio::from(out2))
                .status()
        } else {
            Command::new("cmd.exe")
                .arg("/c")
                .arg(cmdline)
                .stdin(Stdio::from(input_file))
                .stdout(Stdio::from(out1))
                .stderr(Stdio::from(out2))
                .status()
        };
        let code = status.map(|s| s.code().unwrap_or(1)).unwrap_or(1);

        let mut ctl_file2 = ctl_reader.into_inner();
        let _ = ctl_file2.write_all(format!("{}\n", code).as_bytes());
        let _ = ctl_file2.flush();
        code
    }
}

fn service_main_vt(pipe_ctl: &str, pipe_data: &str, pipe_input: &str) -> i32 {
    unsafe {
        const PIPE_ACCESS_DUPLEX_CONST: u32 = 0x00000003;
        let data_w = to_wide(pipe_data);
        let h_data = CreateNamedPipeW(
            PCWSTR(data_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h_data.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h_data, Some(std::ptr::null_mut()));
        let data_file = std::fs::File::from_raw_handle(h_data.0);

        let input_w = to_wide(pipe_input);
        let h_input = CreateNamedPipeW(
            PCWSTR(input_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h_input.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h_input, Some(std::ptr::null_mut()));
        let input_file = std::fs::File::from_raw_handle(h_input.0);

        let ctl_w = to_wide(pipe_ctl);
        let h_ctl = CreateNamedPipeW(
            PCWSTR(ctl_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            8 * 1024,
            8 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h_ctl.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h_ctl, Some(std::ptr::null_mut()));
        let ctl_file = std::fs::File::from_raw_handle(h_ctl.0);
        let mut ctl_reader = std::io::BufReader::new(ctl_file);

        let mut cmdline = String::new();
        if ctl_reader.read_line(&mut cmdline).is_err() {
            return 1;
        }
        let cmdline = cmdline.trim_end_matches('\n').trim_end_matches('\r').to_string();

        let mut input_read_side = HANDLE::default();
        let mut input_write_side = HANDLE::default();
        let ok1 = CreatePipe(&mut input_read_side, &mut input_write_side, None, 0).is_ok();
        if !ok1 {
            return 1;
        }
        let mut output_read_side = HANDLE::default();
        let mut output_write_side = HANDLE::default();
        let ok2 = CreatePipe(&mut output_read_side, &mut output_write_side, None, 0).is_ok();
        if !ok2 {
            return 1;
        }
        let size = COORD { X: 120, Y: 30 };
        let hpc = match CreatePseudoConsole(size, input_read_side, output_write_side, 0) {
            Ok(h) => h,
            Err(_) => return 1,
        };

        let mut required_bytes: usize = 0;
        let _ = InitializeProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST(std::ptr::null_mut()), 1, 0, &mut required_bytes);
        let mut lp_attribute_list: Vec<u8> = vec![0; required_bytes];
        let mut si_ex = STARTUPINFOEXW::default();
        si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si_ex.lpAttributeList = LPPROC_THREAD_ATTRIBUTE_LIST(lp_attribute_list.as_mut_ptr() as *mut _);
        let ok_init = InitializeProcThreadAttributeList(si_ex.lpAttributeList, 1, 0, &mut required_bytes).is_ok();
        if !ok_init {
            let _ = ClosePseudoConsole(hpc);
            return 1;
        }
        let ok_upd = UpdateProcThreadAttribute(
            si_ex.lpAttributeList,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            Some(&hpc as *const _ as *mut c_void),
            std::mem::size_of::<HPCON>(),
            None,
            None,
        )
        .is_ok();
        if !ok_upd {
            let _ = ClosePseudoConsole(hpc);
            return 1;
        }

        let mut pi = PROCESS_INFORMATION::default();
        let c = if cmdline.is_empty() { "/k".to_string() } else { format!("/c {}", cmdline) };
        let full = format!("cmd.exe {}", c);
        let mut wide: Vec<u16> = full.encode_utf16().chain(std::iter::once(0)).collect();
        let ok = CreateProcessW(
            PCWSTR(std::ptr::null()),
            PWSTR(wide.as_mut_ptr()),
            None,
            None,
            false,
            PROCESS_CREATION_FLAGS(EXTENDED_STARTUPINFO_PRESENT.0 | CREATE_UNICODE_ENVIRONMENT.0),
            None,
            PCWSTR(std::ptr::null()),
            &si_ex.StartupInfo,
            &mut pi,
        )
        .is_ok();
        if !ok || pi.hProcess.is_invalid() || pi.hThread.is_invalid() {
            let _ = ClosePseudoConsole(hpc);
            return 1;
        }

        let out_file = std::fs::File::from_raw_handle(output_read_side.0);
        let in_file = input_file;
        let in_write = std::fs::File::from_raw_handle(input_write_side.0);

        let out_clone = match data_file.try_clone() { Ok(f) => f, Err(_) => { let _ = ClosePseudoConsole(hpc); return 1; } };

        let t_out = std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(out_file);
            let mut out = out_clone;
            let _ = std::io::copy(&mut reader, &mut out);
            let _ = out.flush();
        });

        let t_in = std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(in_file);
            let mut writer = in_write;
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = writer.write_all(&buf[..n]);
                        let _ = writer.flush();
                    }
                    Err(_) => break,
                }
            }
        });

        WaitForSingleObject(pi.hProcess, INFINITE);
        let mut code: u32 = 1;
        let _ = GetExitCodeProcess(pi.hProcess, &mut code);
        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        let _ = ClosePseudoConsole(hpc);

        let _ = t_out.join();
        let _ = t_in.join();

        let mut ctl_file2 = ctl_reader.into_inner();
        let _ = ctl_file2.write_all(format!("{}\n", code).as_bytes());
        let _ = ctl_file2.flush();
        code as i32
    }
}

fn launch_service_and_send_piped3(cmdline: &str) -> i32 {
    let pipe_ctl = pipe_name();
    let pipe_data = pipe_name();
    let pipe_input = pipe_name();

    let exe = env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("rust.exe"));
    let exe_str = exe.display().to_string();
    let args = format!("--service --pipe-ctl {} --pipe-data {} --pipe-input {}", pipe_ctl, pipe_data, pipe_input);
    let mut file_w: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut sei = SHELLEXECUTEINFOW::default();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = HWND(std::ptr::null_mut());
        sei.lpVerb = w!("runas");
        sei.lpFile = PCWSTR(file_w.as_mut_ptr());
        sei.lpParameters = PCWSTR(params_w.as_mut_ptr());
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            let _ = Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-Command")
                .arg(format!(
                    "Start-Process -Verb RunAs -FilePath '{}' -ArgumentList '{}'",
                    exe_str, args
                ))
                .status();
        }
    }

    let pipe_data_clone = pipe_data.clone();
    let t_out = std::thread::spawn(move || {
        for _ in 0..200 {
            match std::fs::OpenOptions::new().read(true).open(&pipe_data_clone) {
                Ok(f) => {
                    let mut reader = std::io::BufReader::new(f);
                    let mut out = std::io::stdout();
                    let mut lock = out.lock();
                    let _ = std::io::copy(&mut reader, &mut lock);
                    let _ = lock.flush();
                    return;
                }
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    });

    let pipe_input_clone = pipe_input.clone();
    let t_in = std::thread::spawn(move || {
        for _ in 0..200 {
            match std::fs::OpenOptions::new().write(true).open(&pipe_input_clone) {
                Ok(mut f) => {
                    let mut stdin = std::io::stdin();
                    let mut buf = [0u8; 4096];
                    loop {
                        match stdin.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let _ = f.write_all(&buf[..n]);
                                let _ = f.flush();
                            }
                            Err(_) => break,
                        }
                    }
                    return;
                }
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    });

    let mut tries = 0;
    let exit_code: i32;
    loop {
        let opened = std::fs::OpenOptions::new().read(true).write(true).open(&pipe_ctl);
        match opened {
            Ok(mut f) => {
                let _ = f.write_all(format!("{}\n", cmdline).as_bytes());
                let _ = f.flush();
                let mut r = std::io::BufReader::new(f);
                let mut s = String::new();
                let _ = r.read_line(&mut s);
                exit_code = s.trim().parse::<i32>().unwrap_or(1);
                break;
            }
            Err(_) => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
                if tries > 200 {
                    return 1;
                }
            }
        }
    }
    let _ = t_out.join();
    let _ = t_in.join();
    exit_code
}
fn launch_service_vt(cmdline: &str) -> i32 {
    let pipe_ctl = pipe_name();
    let pipe_data = pipe_name();
    let pipe_input = pipe_name();

    let exe = env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("rust.exe"));
    let exe_str = exe.display().to_string();
    let args = format!("--service --vt --pipe-ctl {} --pipe-data {} --pipe-input {}", pipe_ctl, pipe_data, pipe_input);
    let mut file_w: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut sei = SHELLEXECUTEINFOW::default();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = HWND(std::ptr::null_mut());
        sei.lpVerb = w!("runas");
        sei.lpFile = PCWSTR(file_w.as_mut_ptr());
        sei.lpParameters = PCWSTR(params_w.as_mut_ptr());
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            let _ = Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-ExecutionPolicy")
                .arg("Bypass")
                .arg("-Command")
                .arg(format!(
                    "Start-Process -Verb RunAs -FilePath '{}' -ArgumentList '{}'",
                    exe_str, args
                ))
                .status();
        }
    }

    let pipe_data_clone = pipe_data.clone();
    let t_out = std::thread::spawn(move || {
        for _ in 0..200 {
            match std::fs::OpenOptions::new().read(true).open(&pipe_data_clone) {
                Ok(f) => {
                    let mut reader = std::io::BufReader::new(f);
                    let mut out = std::io::stdout();
                    let mut lock = out.lock();
                    let _ = std::io::copy(&mut reader, &mut lock);
                    let _ = lock.flush();
                    return;
                }
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    });

    let pipe_input_clone = pipe_input.clone();
    let t_in = std::thread::spawn(move || {
        for _ in 0..200 {
            match std::fs::OpenOptions::new().write(true).open(&pipe_input_clone) {
                Ok(mut f) => {
                    let mut stdin = std::io::stdin();
                    let mut buf = [0u8; 4096];
                    loop {
                        match stdin.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let _ = f.write_all(&buf[..n]);
                                let _ = f.flush();
                            }
                            Err(_) => break,
                        }
                    }
                    return;
                }
                Err(_) => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    });

    let mut tries = 0;
    let exit_code: i32;
    loop {
        let opened = std::fs::OpenOptions::new().read(true).write(true).open(&pipe_ctl);
        match opened {
            Ok(mut f) => {
                let _ = f.write_all(format!("{}\n", cmdline).as_bytes());
                let _ = f.flush();
                let mut r = std::io::BufReader::new(f);
                let mut s = String::new();
                let _ = r.read_line(&mut s);
                exit_code = s.trim().parse::<i32>().unwrap_or(1);
                break;
            }
            Err(_) => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
                if tries > 200 {
                    return 1;
                }
            }
        }
    }
    let _ = t_out.join();
    let _ = t_in.join();
    exit_code
}
fn service_main(pipe: &str) -> i32 {
    unsafe {
        const PIPE_ACCESS_DUPLEX_CONST: u32 = 0x00000003;
        let name_w = to_wide(pipe);
        let h = CreateNamedPipeW(
            PCWSTR(name_w.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(PIPE_ACCESS_DUPLEX_CONST),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(std::ptr::null_mut()),
        );
        if h.is_invalid() {
            return 1;
        }
        let _ = ConnectNamedPipe(h, Some(std::ptr::null_mut()));
        let file = std::fs::File::from_raw_handle(h.0);
        let mut reader = std::io::BufReader::new(file);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return 1;
        }
        let line = line.trim_end_matches('\n').trim_end_matches('\r').to_string();
        let code = {
            if line.is_empty() {
                let status = Command::new("cmd.exe").arg("/k").status();
                status.map(|s| s.code().unwrap_or(1)).unwrap_or(1)
            } else {
                let status = Command::new("cmd.exe").arg("/c").arg(line).status();
                status.map(|s| s.code().unwrap_or(1)).unwrap_or(1)
            }
        };
        let mut f = reader.into_inner();
        let _ = f.write_all(format!("{}\n", code).as_bytes());
        let _ = f.flush();
        code
    }
}

fn launch_service_and_send(pipe: &str, cmdline: &str) -> i32 {
    let exe = env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("rust.exe"));
    let exe_str = exe.display().to_string();
    let args = format!("--service --pipe {}", pipe);
    let mut file_w: Vec<u16> = exe_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut params_w: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut sei = SHELLEXECUTEINFOW::default();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.hwnd = HWND(std::ptr::null_mut());
        sei.lpVerb = w!("runas");
        sei.lpFile = PCWSTR(file_w.as_mut_ptr());
        sei.lpParameters = PCWSTR(params_w.as_mut_ptr());
        let ok = ShellExecuteExW(&mut sei).is_ok();
        if !ok || sei.hProcess.is_invalid() {
            return 1;
        }
    }

    let mut tries = 0;
    let exit_code: i32;
    loop {
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe);
        match opened {
            Ok(mut f) => {
                let _ = f.write_all(format!("{}\n", cmdline).as_bytes());
                let _ = f.flush();
                let mut s = String::new();
                let _ = f.read_to_string(&mut s);
                exit_code = s.trim().parse::<i32>().unwrap_or(1);
                break;
            }
            Err(_) => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
                if tries > 200 {
                    return 1;
                }
            }
        }
    }
    exit_code
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let program = args.get(0).cloned().unwrap_or_else(|| "don-rs".to_string());
    let rest = if args.len() > 1 { args[1..].to_vec() } else { Vec::new() };

    if rest.len() >= 2 && rest[0] == "--service" {
        if let Some(p) = rest.iter().position(|x| x == "--pipe") {
            if p + 1 < rest.len() {
                let code = service_main(&rest[p + 1]);
                std::process::exit(code);
            }
        }
        if rest.len() >= 4 && rest[1] == "--switch-token" {
            if let Some(p) = rest.iter().position(|x| x == "--target-pid") {
                if p + 1 < rest.len() {
                    let pid_s = &rest[p + 1];
                    let pid: u32 = pid_s.parse().unwrap_or(0);
                    let code = service_main_switch_token(pid);
                    std::process::exit(code);
                }
            }
            std::process::exit(1);
        }
        if rest.len() >= 5 && rest[1] == "--attached" {
            if let Some(p) = rest.iter().position(|x| x == "--client-pid") {
                if p + 1 < rest.len() {
                    let pid_s = &rest[p + 1];
                    let pid: u32 = pid_s.parse().unwrap_or(0);
                    if let Some(c) = rest.iter().position(|x| x == "--cmd") {
                        if c + 1 < rest.len() {
                            let cmdline = rest[(c + 1)..].join(" ");
                            unsafe {
                                let _ = AttachConsole(pid);
                            }
                            let status = if cmdline.is_empty() {
                                Command::new("cmd.exe").arg("/k").status()
                            } else {
                                Command::new("cmd.exe").arg("/c").arg(cmdline).status()
                            };
                            let code = status.map(|s| s.code().unwrap_or(1)).unwrap_or(1);
                            unsafe { let _ = FreeConsole(); }
                            std::process::exit(code);
                        }
                    }
                }
            }
            std::process::exit(1);
        }
        let p_ctl = rest.iter().position(|x| x == "--pipe-ctl");
        let p_data = rest.iter().position(|x| x == "--pipe-data");
        let p_in = rest.iter().position(|x| x == "--pipe-input");
        if rest.len() >= 7 && rest[1] == "--vt" {
            if let (Some(pc), Some(pd), Some(pi)) = (p_ctl, p_data, p_in) {
                if pc + 1 < rest.len() && pd + 1 < rest.len() && pi + 1 < rest.len() {
                    let code = service_main_vt(&rest[pc + 1], &rest[pd + 1], &rest[pi + 1]);
                    std::process::exit(code);
                }
            }
            std::process::exit(1);
        }
        if let (Some(pc), Some(pd), Some(pi)) = (p_ctl, p_data, p_in) {
            if pc + 1 < rest.len() && pd + 1 < rest.len() && pi + 1 < rest.len() {
                let code = service_main_piped3(&rest[pc + 1], &rest[pd + 1], &rest[pi + 1]);
                std::process::exit(code);
            }
        }
        std::process::exit(1);
    }
    if rest.len() >= 3 && rest[0] == "--client" {
        if let Some(p) = rest.iter().position(|x| x == "--pipe") {
            if p + 1 < rest.len() {
                let pipe = &rest[p + 1];
                let cmd = rest[(p + 2)..].join(" ");
                let mut tries = 0;
                loop {
                    let opened = std::fs::OpenOptions::new().read(true).write(true).open(pipe);
                    match opened {
                        Ok(mut f) => {
                            let _ = f.write_all(format!("{}\n", cmd).as_bytes());
                            let _ = f.flush();
                            let mut s = String::new();
                            let _ = f.read_to_string(&mut s);
                            let code = s.trim().parse::<i32>().unwrap_or(1);
                            std::process::exit(code);
                        }
                        Err(_) => {
                            tries += 1;
                            std::thread::sleep(std::time::Duration::from_millis(50));
                            if tries > 200 {
                                std::process::exit(1);
                            }
                        }
                    }
                }
            }
        }
        std::process::exit(1);
    }
    if rest.len() >= 7 && rest[0] == "--client-piped" {
        let p_ctl = rest.iter().position(|x| x == "--pipe-ctl");
        let p_data = rest.iter().position(|x| x == "--pipe-data");
        let p_in = rest.iter().position(|x| x == "--pipe-input");
        if let (Some(pc), Some(pd), Some(pi)) = (p_ctl, p_data, p_in) {
            if pc + 1 < rest.len() && pd + 1 < rest.len() && pi + 1 < rest.len() {
                let pipe_ctl = &rest[pc + 1];
                let pipe_data = &rest[pd + 1];
                let pipe_input = &rest[pi + 1];
                let cmd = rest[((pd + 2).max(pc + 2).max(pi + 2))..].join(" ");
                let pipe_data_clone = pipe_data.clone();
                let t_out = std::thread::spawn(move || {
                    for _ in 0..200 {
                        match std::fs::OpenOptions::new().read(true).open(&pipe_data_clone) {
                            Ok(f) => {
                                let mut reader = std::io::BufReader::new(f);
                                let mut out = std::io::stdout();
                                let mut lock = out.lock();
                                let _ = std::io::copy(&mut reader, &mut lock);
                                let _ = lock.flush();
                                return;
                            }
                            Err(_) => {
                                std::thread::sleep(std::time::Duration::from_millis(50));
                            }
                        }
                    }
                });
                let pipe_input_clone = pipe_input.clone();
                let t_in = std::thread::spawn(move || {
                    for _ in 0..200 {
                        match std::fs::OpenOptions::new().write(true).open(&pipe_input_clone) {
                            Ok(mut f) => {
                                let mut stdin = std::io::stdin();
                                let mut buf = [0u8; 4096];
                                loop {
                                    match stdin.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            let _ = f.write_all(&buf[..n]);
                                            let _ = f.flush();
                                        }
                                        Err(_) => break,
                                    }
                                }
                                return;
                            }
                            Err(_) => {
                                std::thread::sleep(std::time::Duration::from_millis(50));
                            }
                        }
                    }
                });
                let mut tries = 0;
                loop {
                    let opened = std::fs::OpenOptions::new().read(true).write(true).open(&pipe_ctl);
                    match opened {
                        Ok(mut f) => {
                            let _ = f.write_all(format!("{}\n", cmd).as_bytes());
                            let _ = f.flush();
                            let mut r = std::io::BufReader::new(f);
                            let mut s = String::new();
                            let _ = r.read_line(&mut s);
                            let code = s.trim().parse::<i32>().unwrap_or(1);
                            let _ = t_out.join();
                            let _ = t_in.join();
                            std::process::exit(code);
                        }
                        Err(_) => {
                            tries += 1;
                            std::thread::sleep(std::time::Duration::from_millis(50));
                            if tries > 200 {
                                std::process::exit(1);
                            }
                        }
                    }
                }
            }
        }
        std::process::exit(1);
    }

    if rest.len() == 1 && (rest[0] == "--help" || rest[0] == "-h") {
        print_usage();
        return;
    }
    if rest.len() == 1 && rest[0] == "--status" {
        let elevated = is_elevated();
        println!("{}: {}", program, if elevated { "elevated" } else { "not elevated" });
        return;
    }
    if !rest.is_empty() && rest[0] == "--vt" {
        let joined = if rest.len() <= 1 {
            "".to_string()
        } else {
            rest[1..].iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
        };
        let code = if is_elevated() {
            run_direct(&rest[1..].to_vec())
        } else {
            launch_service_vt(&joined)
        };
        std::process::exit(code);
    }

    let code = if is_elevated() {
        run_direct(&rest)
    } else {
        if rest.is_empty() {
            let p = interactive_program();
            launch_token_switch_interactive(&p)
        } else {
            let joined = rest.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
            launch_token_switch(&joined)
        }
    };
    std::process::exit(code);
}
