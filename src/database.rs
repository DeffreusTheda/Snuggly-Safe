use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::crypto::EncryptedData;

const MAGIC_BYTES: &[u8] = b"SNUG";
const HEADER_SIZE: u64 = 1024; // Reserved space for header

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileEntry {
    pub id: String,
    pub original_name: String,
    pub original_extension: String,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub stored_at: DateTime<Utc>,
    pub original_size: u64,
    pub compressed_size: u64,
    pub encrypted_data: EncryptedData,
    pub data_offset: u64,
    pub data_length: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct VaultHeader {
    magic: Vec<u8>,
    version: u32,
    entry_count: u64,
    index_offset: u64,
    created_at: DateTime<Utc>,
    last_modified: DateTime<Utc>,
}

#[derive(Serialize, Deserialize, Default)]
struct VaultIndex {
    entries: BTreeMap<String, u64>, // name -> offset in file
}

pub struct VaultDatabase {
    file: File,
    header: VaultHeader,
    index: VaultIndex,
    file_entries: BTreeMap<String, FileEntry>,
}

impl VaultDatabase {
    pub fn create<P: AsRef<Path>>(path: P) -> Result<Self> {
        let file = File::create(&path)
            .with_context(|| format!("Failed to create vault at {}", path.as_ref().display()))?;
        
        let header = VaultHeader {
            magic: MAGIC_BYTES.to_vec(),
            version: 1,
            entry_count: 0,
            index_offset: HEADER_SIZE,
            created_at: Utc::now(),
            last_modified: Utc::now(),
        };
        
        let index = VaultIndex::default();
        let file_entries = BTreeMap::new();
        
        let mut vault = Self {
            file,
            header,
            index,
            file_entries,
        };
        
        vault.write_header()?;
        vault.write_index()?;
        
        Ok(vault)
    }
    
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("Failed to open vault at {}", path.as_ref().display()))?;
        
        let mut vault = Self {
            file,
            header: VaultHeader::default(),
            index: VaultIndex::default(),
            file_entries: BTreeMap::new(),
        };
        
        vault.read_header()?;
        vault.read_index()?;
        vault.read_all_entries()?;
        
        Ok(vault)
    }
    
    fn read_header(&mut self) -> Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        
        let mut buffer = vec![0u8; HEADER_SIZE as usize];
        self.file.read_exact(&mut buffer)?;
        
        // Find the end of serialized header data
        let header_data_end = buffer.iter()
            .position(|&b| b == 0)
            .unwrap_or(buffer.len());
        
        self.header = bincode::deserialize(&buffer[..header_data_end])
            .context("Failed to deserialize vault header")?;
        
        if self.header.magic != MAGIC_BYTES {
            return Err(anyhow::anyhow!("Invalid vault file - wrong magic bytes"));
        }
        
        if self.header.version != 1 {
            return Err(anyhow::anyhow!("Unsupported vault version: {}", self.header.version));
        }
        
        Ok(())
    }
    
    fn write_header(&mut self) -> Result<()> {
        self.header.last_modified = Utc::now();
        
        let serialized = bincode::serialize(&self.header)
            .context("Failed to serialize vault header")?;
        
        if serialized.len() > HEADER_SIZE as usize {
            return Err(anyhow::anyhow!("Header too large"));
        }
        
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&serialized)?;
        
        // Pad the rest with zeros
        let padding = vec![0u8; HEADER_SIZE as usize - serialized.len()];
        self.file.write_all(&padding)?;
        self.file.flush()?;
        
        Ok(())
    }
    
    fn read_index(&mut self) -> Result<()> {
        self.file.seek(SeekFrom::Start(self.header.index_offset))?;
        
        let mut buffer = Vec::new();
        let mut reader = BufReader::new(&mut self.file);
        
        // Read until we find a separator or EOF
        let mut length_bytes = [0u8; 8];
        reader.read_exact(&mut length_bytes)?;
        let index_length = u64::from_le_bytes(length_bytes);
        
        if index_length > 0 {
            buffer.resize(index_length as usize, 0);
            reader.read_exact(&mut buffer)?;
            
            self.index = bincode::deserialize(&buffer)
                .context("Failed to deserialize vault index")?;
        }
        
        Ok(())
    }
    
    fn write_index(&mut self) -> Result<()> {
        let serialized = bincode::serialize(&self.index)
            .context("Failed to serialize vault index")?;
        
        self.file.seek(SeekFrom::Start(self.header.index_offset))?;
        
        // Write length prefix
        let length = serialized.len() as u64;
        self.file.write_all(&length.to_le_bytes())?;
        self.file.write_all(&serialized)?;
        self.file.flush()?;
        
        Ok(())
    }
    
    fn read_all_entries(&mut self) -> Result<()> {
        for (name, offset) in &self.index.entries {
            self.file.seek(SeekFrom::Start(*offset))?;
            
            let mut length_bytes = [0u8; 8];
            self.file.read_exact(&mut length_bytes)?;
            let entry_length = u64::from_le_bytes(length_bytes);
            
            let mut buffer = vec![0u8; entry_length as usize];
            self.file.read_exact(&mut buffer)?;
            
            let entry: FileEntry = bincode::deserialize(&buffer)
                .context("Failed to deserialize file entry")?;
            
            self.file_entries.insert(name.clone(), entry);
        }
        
        Ok(())
    }
    
    pub fn store_entry(&mut self, name: &str, entry: FileEntry) -> Result<()> {
        // Serialize the entry
        let serialized = bincode::serialize(&entry)
            .context("Failed to serialize file entry")?;
        
        // Find the end of the file for the new entry
        self.file.seek(SeekFrom::End(0))?;
        let entry_offset = self.file.stream_position()?;
        
        // Write entry length prefix and entry data
        let length = serialized.len() as u64;
        self.file.write_all(&length.to_le_bytes())?;
        self.file.write_all(&serialized)?;
        self.file.flush()?;
        
        // Update index
        self.index.entries.insert(name.to_string(), entry_offset);
        self.file_entries.insert(name.to_string(), entry);
        
        // Update header
        self.header.entry_count += 1;
        
        // Rewrite index (it grows, so we append it at the end)
        self.file.seek(SeekFrom::End(0))?;
        let new_index_offset = self.file.stream_position()?;
        self.header.index_offset = new_index_offset;
        
        self.write_index()?;
        self.write_header()?;
        
        Ok(())
    }
    
    pub fn get_entry(&self, name: &str) -> Option<&FileEntry> {
        self.file_entries.get(name)
    }
    
    pub fn list_entries(&self) -> Vec<(&String, &FileEntry)> {
        self.file_entries.iter().collect()
    }
    
    pub fn remove_entry(&mut self, name: &str) -> Result<bool> {
        if self.file_entries.remove(name).is_some() {
            self.index.entries.remove(name);
            self.header.entry_count -= 1;
            
            // Note: In a production system, you'd want to compact the file
            // to reclaim space. For simplicity, we'll just mark it as deleted.
            
            self.write_index()?;
            self.write_header()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    
    pub fn get_stats(&self) -> VaultStats {
        let total_entries = self.file_entries.len();
        let total_original_size: u64 = self.file_entries.values()
            .map(|e| e.original_size)
            .sum();
        let total_compressed_size: u64 = self.file_entries.values()
            .map(|e| e.compressed_size)
            .sum();
        
        let compression_ratio = if total_original_size > 0 {
            (total_compressed_size as f64 / total_original_size as f64) * 100.0
        } else {
            0.0
        };
        
        VaultStats {
            total_entries,
            total_original_size,
            total_compressed_size,
            compression_ratio,
            created_at: self.header.created_at,
            last_modified: self.header.last_modified,
        }
    }
}

pub struct VaultStats {
    pub total_entries: usize,
    pub total_original_size: u64,
    pub total_compressed_size: u64,
    pub compression_ratio: f64,
    pub created_at: DateTime<Utc>,
    pub last_modified: DateTime<Utc>,
}
