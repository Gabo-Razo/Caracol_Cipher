//! bundle.rs - Empaquetado y desempaquetado de directorios completos en memoria.
//! Permite cifrar estructuras completas de carpetas y subcarpetas sin dependencias externas.
//! Magic header: SNDR (Snail Directory Archive).

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

const BUNDLE_MAGIC: &[u8; 4] = b"SNDR";

/// Empaqueta recursivamente una carpeta completa en un búfer en memoria.
pub fn pack_directory(dir_path: &Path) -> Result<(Vec<u8>, String), String> {
    if !dir_path.is_dir() {
        return Err(format!("{} no es un directorio válido", dir_path.display()));
    }

    let dir_name = dir_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("directorio")
        .to_string();

    let mut files = Vec::new();
    collect_files_recursive(dir_path, dir_path, &mut files)?;

    let mut archive = Vec::new();
    archive.extend_from_slice(BUNDLE_MAGIC);
    archive.extend_from_slice(&(files.len() as u32).to_be_bytes());

    for (rel_path, content) in files {
        let rel_bytes = rel_path.as_bytes();
        archive.extend_from_slice(&(rel_bytes.len() as u16).to_be_bytes());
        archive.extend_from_slice(rel_bytes);
        archive.extend_from_slice(&(content.len() as u64).to_be_bytes());
        archive.extend_from_slice(&content);
    }

    let bundle_name = format!("{}.snaildir", dir_name);
    Ok((archive, bundle_name))
}

/// Determina si los datos descifrados corresponden a un archivo de directorio empaquetado.
pub fn is_directory_bundle(data: &[u8]) -> bool {
    data.len() >= 8 && &data[0..4] == BUNDLE_MAGIC
}

/// Desempaqueta un búfer de directorio en el destino indicado.
pub fn unpack_directory(data: &[u8], target_dir: &Path) -> Result<usize, String> {
    if !is_directory_bundle(data) {
        return Err("Cabecera de archivo de directorio (SNDR) inválida".to_string());
    }

    let total_files = u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize;
    let mut offset = 8;
    let mut extracted_count = 0;

    for _ in 0..total_files {
        if offset + 2 > data.len() {
            return Err("Archivo de directorio truncado en longitud de ruta".to_string());
        }
        let path_len = u16::from_be_bytes(data[offset..offset + 2].try_into().unwrap()) as usize;
        offset += 2;

        if offset + path_len > data.len() {
            return Err("Archivo de directorio truncado en ruta relativa".to_string());
        }
        let rel_path_str = String::from_utf8_lossy(&data[offset..offset + path_len]).to_string();
        offset += path_len;

        // Sanitización estricta anti-directory-traversal
        if rel_path_str.contains("..") || rel_path_str.starts_with('/') || rel_path_str.starts_with('\\') {
            return Err(format!("Ruta insegura detectada en el archivo: {}", rel_path_str));
        }

        if offset + 8 > data.len() {
            return Err("Archivo de directorio truncado en tamaño de contenido".to_string());
        }
        let content_len = u64::from_be_bytes(data[offset..offset + 8].try_into().unwrap()) as usize;
        offset += 8;

        if offset + content_len > data.len() {
            return Err("Archivo de directorio truncado en bytes de archivo".to_string());
        }
        let file_content = &data[offset..offset + content_len];
        offset += content_len;

        let dest_path = target_dir.join(&rel_path_str);
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Error al crear carpeta {}: {}", parent.display(), e))?;
        }

        fs::write(&dest_path, file_content)
            .map_err(|e| format!("Error al restaurar archivo {}: {}", dest_path.display(), e))?;

        extracted_count += 1;
    }

    Ok(extracted_count)
}

fn collect_files_recursive(
    base_dir: &Path,
    current_dir: &Path,
    files: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    let entries = fs::read_dir(current_dir)
        .map_err(|e| format!("Error al leer {}: {}", current_dir.display(), e))?;

    for entry in entries {
        let entry = entry.map_err(|e| format!("Error de lectura: {}", e))?;
        let path = entry.path();

        if path.is_dir() {
            collect_files_recursive(base_dir, &path, files)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base_dir)
                .map_err(|e| format!("Error al calcular ruta relativa: {}", e))?
                .to_str()
                .ok_or_else(|| "Nombre de ruta no es UTF-8 válido".to_string())?
                .replace('\\', "/");

            let mut content = Vec::new();
            let mut f = File::open(&path)
                .map_err(|e| format!("Error al abrir {}: {}", path.display(), e))?;
            f.read_to_end(&mut content)
                .map_err(|e| format!("Error al leer {}: {}", path.display(), e))?;

            files.push((rel, content));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pack_unpack_directory() {
        let test_root = Path::new("/tmp/caracol_bundle_test");
        let src_dir = test_root.join("src_project");
        let sub_dir = src_dir.join("subfolder");
        fs::create_dir_all(&sub_dir).unwrap();

        fs::write(src_dir.join("archivo1.txt"), b"Contenido 1").unwrap();
        fs::write(sub_dir.join("archivo2.bin"), b"Contenido binario 2").unwrap();

        let (bundle, bundle_name) = pack_directory(&src_dir).unwrap();
        assert!(is_directory_bundle(&bundle));
        assert_eq!(bundle_name, "src_project.snaildir");

        let dest_dir = test_root.join("restaurado");
        let count = unpack_directory(&bundle, &dest_dir).unwrap();
        assert_eq!(count, 2);

        assert_eq!(fs::read(dest_dir.join("archivo1.txt")).unwrap(), b"Contenido 1");
        assert_eq!(fs::read(dest_dir.join("subfolder/archivo2.bin")).unwrap(), b"Contenido binario 2");

        let _ = fs::remove_dir_all(test_root);
    }
}
