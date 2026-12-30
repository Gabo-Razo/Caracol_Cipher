//! mem.rs - Seguridad en RAM y mitigación anti-forense.
//! Implementa destrucción forzada de memoria sensible en el Drop
//! usando operaciones volátiles para impedir que el compilador las optimice.

use std::ops::{Deref, DerefMut};

/// Sobrescribe una porción de memoria con ceros utilizando escrituras volátiles.
/// Esto garantiza que el compilador LLVM no elimine la operación como "código muerto".
pub fn zeroize_slice(slice: &mut [u8]) {
    unsafe {
        let ptr = slice.as_mut_ptr();
        for i in 0..slice.len() {
            std::ptr::write_volatile(ptr.add(i), 0u8);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Buffer dinámico seguro que se auto-destruye en memoria RAM cuando sale de contexto.
#[derive(Debug, Clone)]
pub struct SecureBuffer {
    data: Vec<u8>,
}

impl SecureBuffer {
    #[allow(dead_code)]
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    pub fn zeroed(size: usize) -> Self {
        Self {
            data: vec![0u8; size],
        }
    }

    #[allow(dead_code)]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    #[allow(dead_code)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    #[allow(dead_code)]
    pub fn into_vec(mut self) -> Vec<u8> {
        let vec = std::mem::take(&mut self.data);
        vec
    }
}

impl Deref for SecureBuffer {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl DerefMut for SecureBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

impl Drop for SecureBuffer {
    fn drop(&mut self) {
        zeroize_slice(&mut self.data);
    }
}

#[cfg(unix)]
unsafe extern "C" {
    fn mlock(addr: *const std::ffi::c_void, len: usize) -> i32;
    fn munlock(addr: *const std::ffi::c_void, len: usize) -> i32;
}

#[cfg(windows)]
unsafe extern "system" {
    fn VirtualLock(lpAddress: *mut std::ffi::c_void, dwSize: usize) -> i32;
    fn VirtualUnlock(lpAddress: *mut std::ffi::c_void, dwSize: usize) -> i32;
    fn IsDebuggerPresent() -> i32;
}

/// Bloquea un slice en la memoria RAM física para impedir que el SO lo envíe al archivo swap/pagefile en disco.
pub fn lock_memory_slice(slice: &[u8]) {
    if slice.is_empty() {
        return;
    }
    #[cfg(unix)]
    unsafe {
        let _ = mlock(slice.as_ptr() as *const std::ffi::c_void, slice.len());
    }
    #[cfg(windows)]
    unsafe {
        let _ = VirtualLock(slice.as_ptr() as *mut std::ffi::c_void, slice.len());
    }
}

/// Desbloquea un slice previamente asegurado en memoria RAM.
pub fn unlock_memory_slice(slice: &[u8]) {
    if slice.is_empty() {
        return;
    }
    #[cfg(unix)]
    unsafe {
        let _ = munlock(slice.as_ptr() as *const std::ffi::c_void, slice.len());
    }
    #[cfg(windows)]
    unsafe {
        let _ = VirtualUnlock(slice.as_ptr() as *mut std::ffi::c_void, slice.len());
    }
}

/// Detecta si hay un depurador o analizador forense adjunto al proceso en tiempo de ejecución.
pub fn is_debugger_present() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/self/status") {
            for line in content.lines() {
                if line.starts_with("TracerPid:") {
                    let pid_str = line["TracerPid:".len()..].trim();
                    if let Ok(pid) = pid_str.parse::<u32>() {
                        return pid != 0;
                    }
                }
            }
        }
        false
    }
    #[cfg(windows)]
    {
        unsafe { IsDebuggerPresent() != 0 }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        false
    }
}

/// Contenedor de clave secreta de 32 bytes con auto-destrucción forense en RAM.
#[derive(Clone)]
pub struct SecureKey {
    key: [u8; 32],
}

impl SecureKey {
    pub fn new(key: [u8; 32]) -> Self {
        lock_memory_slice(&key);
        Self { key }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }
}

impl Drop for SecureKey {
    fn drop(&mut self) {
        unlock_memory_slice(&self.key);
        zeroize_slice(&mut self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zeroize() {
        let mut secret = vec![0xAA; 16];
        zeroize_slice(&mut secret);
        assert_eq!(secret, vec![0u8; 16]);
    }
}
