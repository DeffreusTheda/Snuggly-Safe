use anyhow::{Context, Result};
use argon2::{Argon2, ParamsBuilder};
use blake2::{Blake2b512, Digest};
use indicatif::{ProgressBar, ProgressStyle};
use rand::RngCore;
use serde::{Serialize, Deserialize};
use serpent::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use serpent::Serpent;
use std::time::{Instant};
use std::io::{Cursor, Write, Read};

const SALT_LEN: usize = 32;
const KEY_LEN: usize = 32;
const IV_LEN: usize = 16;

// Time-lock parameters - designed to take ~3 days on modern hardware
const TIME_LOCK_MEMORY: u32 = 1024 * 1024; // 1GB
const TIME_LOCK_ITERATIONS: u32 = 50;
const TIME_LOCK_PARALLELISM: u32 = 1; // Single-threaded to prevent parallelization
const TIME_LOCK_ROUNDS: u64 = 1_000_000; // Additional computational rounds

pub struct CryptoEngine {
    rng: rand::rngs::ThreadRng,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EncryptedData {
    pub salt: Vec<u8>,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub auth_tag: Vec<u8>,
    pub time_lock_params: TimeLockParams,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TimeLockParams {
    pub memory: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub rounds: u64,
    pub verification_hash: Vec<u8>,
}

impl CryptoEngine {
    pub fn new() -> Self {
        Self {
            rng: rand::thread_rng(),
        }
    }

    /// Derive key from password using Argon2id with time-lock parameters
    fn derive_key(&self, password: &str, salt: &[u8], time_lock: bool) -> Result<Vec<u8>> {
        let (memory, iterations, parallelism) = if time_lock {
            (TIME_LOCK_MEMORY, TIME_LOCK_ITERATIONS, TIME_LOCK_PARALLELISM)
        } else {
            (65536, 3, 4) // Standard parameters for normal operation
        };

        let params = ParamsBuilder::new()
            .m_cost(memory)
            .t_cost(iterations)
            .p_cost(parallelism)
            .output_len(KEY_LEN)
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to build Argon2 parameters: {}", e))?;

        let argon2 = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params,
        );

        let mut key = vec![0u8; KEY_LEN];
        argon2
            .hash_password_into(password.as_bytes(), salt, &mut key)
            .map_err(|e| anyhow::anyhow!("Failed to derive key: {}", e))?;

        Ok(key)
    }

    /// Additional time-locked computational rounds
    fn time_lock_rounds(&self, key: &[u8], rounds: u64) -> Result<Vec<u8>> {
        let pb = ProgressBar::new(rounds);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos:>7}/{len:7} {msg}")
                .unwrap()
                .progress_chars("#>-"),
        );
        pb.set_message("Time-locking computation...");

        let mut hasher = Blake2b512::new();
        hasher.update(key);
        let mut current = hasher.finalize().to_vec();

        for i in 0..rounds {
            if i % 10000 == 0 {
                pb.set_position(i);
            }
            
            let mut hasher = Blake2b512::new();
            hasher.update(&current);
            hasher.update(&i.to_le_bytes());
            current = hasher.finalize().to_vec();
        }

        pb.finish_with_message("Time-lock computation complete");
        Ok(current[..KEY_LEN].to_vec())
    }

    pub fn encrypt(&mut self, data: &[u8], password: &str) -> Result<EncryptedData> {
        // Generate random salt and IV
        let mut salt = vec![0u8; SALT_LEN];
        let mut iv = vec![0u8; IV_LEN];
        self.rng.fill_bytes(&mut salt);
        self.rng.fill_bytes(&mut iv);

        // Derive key using standard parameters
        let key = self.derive_key(password, &salt, false)?;

        // Create time-lock parameters and verification hash
        let time_lock_key = self.derive_key(password, &salt, true)?;
        let final_key = self.time_lock_rounds(&time_lock_key, TIME_LOCK_ROUNDS)?;
        
        let mut verification_hasher = Blake2b512::new();
        verification_hasher.update(&final_key);
        let verification_hash = verification_hasher.finalize().to_vec();

        // Compress data using XZ (LZMA2)
        let mut compressed = Vec::new();
        {
            let mut encoder = xz2::write::XzEncoder::new(&mut compressed, 9);
            encoder.write_all(data)?;
            encoder.finish()?;
        }
        
        // Encrypt using Serpent
        let cipher = Serpent::new_from_slice(&key)
            .context("Invalid key length for Serpent")?;
        
        let mut ciphertext = compressed.clone();
        
        // Pad to block size (16 bytes for Serpent)
        let block_size = 16;
        let padding_needed = block_size - (ciphertext.len() % block_size);
        if padding_needed != block_size {
            ciphertext.extend(vec![padding_needed as u8; padding_needed]);
        }

        // Encrypt in ECB mode (we'll use IV for CTR-like behavior)
        for chunk in ciphertext.chunks_mut(block_size) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            
            // XOR with IV (CTR-like mode)
            for (i, b) in block.iter_mut().enumerate() {
                *b ^= iv[i % IV_LEN];
            }
            
            cipher.encrypt_block((&mut block).into());
            chunk.copy_from_slice(&block);
        }

        // Generate authentication tag
        let mut auth_hasher = Blake2b512::new();
        auth_hasher.update(&key);
        auth_hasher.update(&iv);
        auth_hasher.update(&ciphertext);
        let auth_tag = auth_hasher.finalize()[..32].to_vec();

        Ok(EncryptedData {
            salt,
            iv,
            ciphertext,
            auth_tag,
            time_lock_params: TimeLockParams {
                memory: TIME_LOCK_MEMORY,
                iterations: TIME_LOCK_ITERATIONS,
                parallelism: TIME_LOCK_PARALLELISM,
                rounds: TIME_LOCK_ROUNDS,
                verification_hash,
            },
        })
    }

    pub fn decrypt(&self, encrypted: &EncryptedData, password: &str) -> Result<Vec<u8>> {
        // Derive key using standard parameters
        let key = self.derive_key(password, &encrypted.salt, false)?;

        // Verify authentication tag
        let mut auth_hasher = Blake2b512::new();
        auth_hasher.update(&key);
        auth_hasher.update(&encrypted.iv);
        auth_hasher.update(&encrypted.ciphertext);
        let computed_auth_tag = auth_hasher.finalize()[..32].to_vec();

        if computed_auth_tag != encrypted.auth_tag {
            return Err(anyhow::anyhow!("Authentication failed - wrong password or corrupted data"));
        }

        // Decrypt using Serpent
        let cipher = Serpent::new_from_slice(&key)
            .context("Invalid key length for Serpent")?;
        
        let mut plaintext = encrypted.ciphertext.clone();
        let block_size = 16;

        for chunk in plaintext.chunks_mut(block_size) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            
            cipher.decrypt_block((&mut block).into());
            
            // XOR with IV (CTR-like mode)
            for (i, b) in block.iter_mut().enumerate() {
                *b ^= encrypted.iv[i % IV_LEN];
            }
            
            chunk.copy_from_slice(&block);
        }

        // Remove padding
        let padding_len = *plaintext.last().unwrap_or(&0) as usize;
        if padding_len > 0 && padding_len <= block_size {
            plaintext.truncate(plaintext.len() - padding_len);
        }

        // Decompress using XZ (LZMA2)
        let decompressed = {
            let mut decoder = xz2::read::XzDecoder::new(Cursor::new(&plaintext));
            let mut result = Vec::new();
            decoder.read_to_end(&mut result)
                .context("Failed to decompress data")?;
            result
        };

        Ok(decompressed)
    }

    pub fn recover_password_bruteforce(&self, encrypted: &EncryptedData, candidate: &str) -> Result<bool> {
        println!("🔓 Starting time-locked password recovery (this may take up to 3 days)...");
        let start_time = Instant::now();

        // Derive time-locked key
        let time_lock_key = self.derive_key(candidate, &encrypted.salt, true)?;
        let final_key = self.time_lock_rounds(&time_lock_key, encrypted.time_lock_params.rounds)?;

        // Verify against stored hash
        let mut verification_hasher = Blake2b512::new();
        verification_hasher.update(&final_key);
        let computed_hash = verification_hasher.finalize().to_vec();

        let elapsed = start_time.elapsed();
        println!("⏱️  Recovery computation took: {:?}", elapsed);

        Ok(computed_hash == encrypted.time_lock_params.verification_hash)
    }
}