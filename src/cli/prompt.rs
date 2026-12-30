//! prompt.rs - Lectura interactiva de contraseñas sin eco en terminal.
//! Compatible con Unix (Linux, macOS) y Windows sin crates externos.

use std::io::{self, Write};

/// Lee una contraseña de forma segura desde la terminal sin mostrar caracteres en pantalla.
pub fn read_secure_passphrase(prompt: &str) -> Result<String, String> {
    eprint!("{}", prompt);
    io::stderr().flush().map_err(|e| format!("Error en flush: {}", e))?;

    #[cfg(unix)]
    let password = read_unix_password()?;

    #[cfg(windows)]
    let password = read_windows_password()?;

    #[cfg(not(any(unix, windows)))]
    let password = read_fallback_password()?;

    eprintln!();

    if password.is_empty() {
        return Err("La contraseña no puede estar vacía".to_string());
    }

    Ok(password)
}

#[cfg(unix)]
fn read_unix_password() -> Result<String, String> {
    use std::process::Command;

    // Desactivar eco en la terminal
    let stty_status = Command::new("stty")
        .arg("-echo")
        .status();

    let mut line = String::new();
    let res = io::stdin().read_line(&mut line);

    // Restaurar eco inmediatamente
    if stty_status.is_ok() {
        let _ = Command::new("stty").arg("echo").status();
    }

    res.map_err(|e| format!("Error al leer entrada del usuario: {}", e))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(windows)]
fn read_windows_password() -> Result<String, String> {
    unsafe extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> *mut std::ffi::c_void;
        fn GetConsoleMode(hConsoleHandle: *mut std::ffi::c_void, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: *mut std::ffi::c_void, dwMode: u32) -> i32;
    }

    const STD_INPUT_HANDLE: u32 = 4294967286; // ((DWORD)-10)
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut original_mode = 0u32;
    let mode_ok = unsafe { GetConsoleMode(handle, &mut original_mode) != 0 };

    if mode_ok {
        unsafe {
            SetConsoleMode(handle, original_mode & !ENABLE_ECHO_INPUT);
        }
    }

    let mut line = String::new();
    let res = io::stdin().read_line(&mut line);

    if mode_ok {
        unsafe {
            SetConsoleMode(handle, original_mode);
        }
    }

    res.map_err(|e| format!("Error al leer entrada: {}", e))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(not(any(unix, windows)))]
fn read_fallback_password() -> Result<String, String> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)
        .map_err(|e| format!("Error al leer entrada: {}", e))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}
