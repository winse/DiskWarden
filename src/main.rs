#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

use agentvault::cli::{run_cli, Cli};
use clap::Parser;
use std::process::ExitCode;

#[cfg(all(target_os = "windows", not(debug_assertions)))]
fn attach_parent_console_if_cli() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] != "mcp" && args[1] != "internal-compact-vhdx" {
        unsafe {
            windows_sys::Win32::System::Console::AttachConsole(
                windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
            );
        }
    }
}

fn main() -> ExitCode {
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    attach_parent_console_if_cli();

    let cli = Cli::parse();
    let code = run_cli(cli);
    ExitCode::from(code as u8)
}
