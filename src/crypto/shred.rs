//! shred.rs - Trituración destructiva de archivos y directorios (Anti-Data-Carving).
//! Invalida completamente herramientas forenses como Photorec, Autopsy, Recuva o Scalpel.
//! 100% Rust std sin dependencias externas.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use super::rand::fill_secure_random;

/// Tritura de forma destructiva y permanente un archivo o directorio.
pub fn secure_shred(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("La ruta a triturar no existe: {}", path.display()));
    }

    if path.is_dir() {
        shred_directory_recursive(path)
    } else {
        shred_single_file(path)
    }
}

/// Trituración destructiva en 6 fases de un archivo individual
fn shred_single_file(path: &Path) -> Result<(), String> {
    let metadata = fs::metadata(path)
        .map_err(|e| format!("Error de metadatos al triturar {}: {}", path.display(), e))?;

    let file_len = metadata.len() as usize;

    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("No se pudo abrir {} para trituración: {}", path.display(), e))?;

    let buffer_size = 64 * 1024; // 64 KB por fragmento

    // Fase 1: Sobrescritura con bits altos (0xFF)
    let ones = vec![0xFFu8; buffer_size];
    let mut written = 0;
    while written < file_len {
        let chunk = (file_len - written).min(ones.len());
        file.write_all(&ones[..chunk])
            .map_err(|e| format!("Error en fase 1 de trituración (0xFF): {}", e))?;
        written += chunk;
    }
    let _ = file.sync_data();

    // Fase 2: Sobrescritura con bits bajos (0x00)
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Error en seek para fase 2: {}", e))?;
    let zeros = vec![0x00u8; buffer_size];
    written = 0;
    while written < file_len {
        let chunk = (file_len - written).min(zeros.len());
        file.write_all(&zeros[..chunk])
            .map_err(|e| format!("Error en fase 2 de trituración (0x00): {}", e))?;
        written += chunk;
    }
    let _ = file.sync_data();

    // Fase 3: Sobrescritura con entropía criptográfica aleatoria pura
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Error en seek para fase 3: {}", e))?;
    let mut rand_buf = vec![0u8; buffer_size];
    written = 0;
    while written < file_len {
        let chunk = (file_len - written).min(rand_buf.len());
        fill_secure_random(&mut rand_buf[..chunk])?;
        file.write_all(&rand_buf[..chunk])
            .map_err(|e| format!("Error en fase 3 de trituración (CSPRNG): {}", e))?;
        written += chunk;
    }

    // Fase 4: Descarga física de caché al hardware del disco
    file.sync_all()
        .map_err(|e| format!("Error en sync de hardware al triturar: {}", e))?;

    // Fase 5: Truncamiento a 0 bytes
    let _ = file.set_len(0);
    drop(file);

    // Fase 6: Ofuscación del nombre de inodo / registro MFT
    let parent = path.parent().unwrap_or(Path::new("."));
    let mut rand_bytes = [0u8; 8];
    fill_secure_random(&mut rand_bytes)?;
    let obfuscated_name = format!("shred_{:016x}.tmp", u64::from_be_bytes(rand_bytes));
    let obfuscated_path = parent.join(obfuscated_name);

    if fs::rename(path, &obfuscated_path).is_ok() {
        fs::remove_file(&obfuscated_path)
            .map_err(|e| format!("Error al desvincular archivo triturado: {}", e))?;
    } else {
        fs::remove_file(path)
            .map_err(|e| format!("Error al desvincular archivo original: {}", e))?;
    }

    Ok(())
}

/// Trituración recursiva de un directorio completo
fn shred_directory_recursive(dir_path: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir_path)
        .map_err(|e| format!("Error al listar directorio {}: {}", dir_path.display(), e))?;

    for entry in entries {
        let entry = entry.map_err(|e| format!("Error de entrada: {}", e))?;
        let entry_path = entry.path();
        if entry_path.is_dir() {
            shred_directory_recursive(&entry_path)?;
        } else {
            shred_single_file(&entry_path)?;
        }
    }

    fs::remove_dir(dir_path)
        .map_err(|e| format!("Error al eliminar directorio vacío {}: {}", dir_path.display(), e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_shred_file() {
        let test_file = Path::new("/tmp/caracol_shred_test.bin");
        fs::write(test_file, b"DATO ULTRA SECRETO PARA TRITURAR FORENSEMENTE").unwrap();
        assert!(test_file.exists());

        secure_shred(test_file).unwrap();
        assert!(!test_file.exists());
    }
}
