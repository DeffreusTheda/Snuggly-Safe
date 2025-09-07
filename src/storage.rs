use anyhow::{Context, Result};
use chrono::Utc;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use blake2::{Blake2b512, Digest};

use crate::crypto::CryptoEngine;
use crate::database::{FileEntry, VaultDatabase};

pub fn store_file(
    db: &mut VaultDatabase,
    file_path: &Path,
    custom_name: Option<&str>,
) -> Result<String> {
    // Read the file
    let data = fs::read(file_path)
        .with_context(|| format!("Failed to read file: {}", file_path.display()))?;
    
    // Get file metadata
    let metadata = fs::metadata(file_path)
        .with_context(|| format!("Failed to get file metadata: {}", file_path.display()))?;
    
    let original_name = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed")
        .to_string();
    
    let original_extension = file_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    
    let stored_name = custom_name.unwrap_or(&original_name).to_string();
    
    // Check if name already exists
    if db.get_entry(&stored_name).is_some() {
        return Err(anyhow::anyhow!("File '{}' already exists in vault", stored_name));
    }
    
    // Get password from user
    let password = rpassword::prompt_password("Enter password for this file: ")
        .context("Failed to read password")?;
    
    if password.is_empty() {
        return Err(anyhow::anyhow!("Password cannot be empty"));
    }
    
    // Confirm password
    let confirm_password = rpassword::prompt_password("Confirm password: ")
        .context("Failed to read password confirmation")?;
    
    if password != confirm_password {
        return Err(anyhow::anyhow!("Passwords do not match"));
    }
    
    println!("🔐 Encrypting and compressing file...");
    
    // Encrypt the data
    let mut crypto = CryptoEngine::new();
    let encrypted_data = crypto.encrypt(&data, &password)
        .context("Failed to encrypt file")?;
    
    let compressed_size = encrypted_data.ciphertext.len() as u64;
    
    // Create file entry
    let entry = FileEntry {
        id: format!("{:x}", Blake2b512::digest(stored_name.as_bytes()))[..16].to_string(),
        original_name,
        original_extension,
        created_at: metadata.created()
            .ok()
            .and_then(|t| t.into())
            .unwrap_or_else(|| Utc::now().into()).into(),
        modified_at: metadata.modified()
            .ok()
            .and_then(|t| t.into())
            .unwrap_or_else(|| Utc::now().into()).into(),
        stored_at: Utc::now(),
        original_size: data.len() as u64,
        compressed_size,
        encrypted_data,
        data_offset: 0, // Will be set by database
        data_length: compressed_size,
    };
    
    // Store in database
    db.store_entry(&stored_name, entry)?;
    
    Ok(stored_name)
}

pub fn retrieve_file(
    db: &mut VaultDatabase,
    name: &str,
    output_path: Option<&Path>,
) -> Result<PathBuf> {
    let entry = db.get_entry(name)
        .ok_or_else(|| anyhow::anyhow!("File '{}' not found in vault", name))?;
    
    // Get password from user
    let password = rpassword::prompt_password("Enter password: ")
        .context("Failed to read password")?;
    
    println!("🔓 Decrypting and decompressing file...");
    
    // Decrypt the data
    let crypto = CryptoEngine::new();
    let decrypted_data = crypto.decrypt(&entry.encrypted_data, &password)
        .context("Failed to decrypt file - wrong password?")?;
    
    // Determine output path
    let output_file = if let Some(path) = output_path {
        PathBuf::from(path)
    } else {
        let filename = if entry.original_extension.is_empty() {
            entry.original_name.clone()
        } else {
            format!("{}.{}", entry.original_name, entry.original_extension)
        };
        PathBuf::from(filename)
    };
    
    // Write decrypted data to file
    fs::write(&output_file, &decrypted_data)
        .with_context(|| format!("Failed to write to: {}", output_file.display()))?;
    
    println!("📁 Original size: {} bytes", entry.original_size);
    println!("📦 Compressed size: {} bytes", entry.compressed_size);
    println!("🗜️  Compression ratio: {:.1}%", 
        (entry.compressed_size as f64 / entry.original_size as f64) * 100.0);
    
    Ok(output_file)
}

pub fn list_files(db: &VaultDatabase) -> Result<()> {
    let entries = db.list_entries();
    
    if entries.is_empty() {
        println!("📭 Vault is empty");
        return Ok(());
    }
    
    println!("📚 Files in vault:");
    println!("{:<20} {:<15} {:<12} {:<12} {:<20}", 
        "Name", "Extension", "Original", "Compressed", "Stored At");
    println!("{}", "─".repeat(85));
    
    for (name, entry) in entries {
        let size_str = format_size(entry.original_size);
        let compressed_str = format_size(entry.compressed_size);
        let stored_at = entry.stored_at.format("%Y-%m-%d %H:%M").to_string();
        
        println!("{:<20} {:<15} {:<12} {:<12} {:<20}", 
            truncate_string(name, 20),
            truncate_string(&entry.original_extension, 15),
            size_str,
            compressed_str,
            stored_at);
    }
    
    Ok(())
}

pub fn remove_file(db: &mut VaultDatabase, name: &str) -> Result<()> {
    if !db.remove_entry(name)? {
        return Err(anyhow::anyhow!("File '{}' not found in vault", name));
    }
    
    Ok(())
}

pub fn recover_password(db: &VaultDatabase, name: &str) -> Result<String> {
    let entry = db.get_entry(name)
        .ok_or_else(|| anyhow::anyhow!("File '{}' not found in vault", name))?;
    
    println!("🔍 Password recovery for file '{}'", name);
    println!("⚠️  Warning: This process may take up to 3 days!");
    
    print!("Do you want to continue? [y/N]: ");
    io::stdout().flush()?;
    
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    
    if !input.trim().to_lowercase().starts_with('y') {
        return Err(anyhow::anyhow!("Recovery cancelled by user"));
    }
    
    println!("🔍 Starting password recovery...");
    println!("💡 Hint: Try common passwords you might have used");
    
    // In a real implementation, you would:
    // 1. Ask for password hints or common passwords to try
    // 2. Implement a more sophisticated recovery mechanism
    // 3. Perhaps use a dictionary attack with time-locked verification
    
    let candidate = rpassword::prompt_password("Enter candidate password to verify: ")
        .context("Failed to read candidate password")?;
    
    let crypto = CryptoEngine::new();
    let is_correct = crypto.recover_password_bruteforce(&entry.encrypted_data, &candidate)?;
    
    if is_correct {
        Ok(candidate)
    } else {
        Err(anyhow::anyhow!("Password recovery failed - candidate password is incorrect"))
    }
}

pub fn show_stats(db: &VaultDatabase) -> Result<()> {
    let stats = db.get_stats();
    
    println!("📊 Vault Statistics");
    println!("═══════════════════");
    println!("📁 Total files: {}", stats.total_entries);
    println!("📏 Original size: {}", format_size(stats.total_original_size));
    println!("🗜️  Compressed size: {}", format_size(stats.total_compressed_size));
    println!("📉 Compression ratio: {:.1}%", stats.compression_ratio);
    println!("🕐 Created: {}", stats.created_at.format("%Y-%m-%d %H:%M:%S UTC"));
    println!("🕑 Last modified: {}", stats.last_modified.format("%Y-%m-%d %H:%M:%S UTC"));
    
    let space_saved = stats.total_original_size.saturating_sub(stats.total_compressed_size);
    println!("💾 Space saved: {} ({:.1}%)", 
        format_size(space_saved),
        if stats.total_original_size > 0 {
            (space_saved as f64 / stats.total_original_size as f64) * 100.0
        } else {
            0.0
        });
    
    Ok(())
}

fn format_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    const THRESHOLD: f64 = 1024.0;
    
    if bytes == 0 {
        return "0 B".to_string();
    }
    
    let mut size = bytes as f64;
    let mut unit_index = 0;
    
    while size >= THRESHOLD && unit_index < UNITS.len() - 1 {
        size /= THRESHOLD;
        unit_index += 1;
    }
    
    if unit_index == 0 {
        format!("{} {}", bytes, UNITS[unit_index])
    } else {
        format!("{:.1} {}", size, UNITS[unit_index])
    }
}

fn truncate_string(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}...", &s[..max_len.saturating_sub(3)])
    }
}