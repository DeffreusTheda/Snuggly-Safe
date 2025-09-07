# Snuggly Safe 🥰

A bespoke CLI tool for erm indomitable storage of unquestionably serious and top shecret media files. Built with Rust just because. It's unmistakebly _authentic_ with sigmatic autistic finalistic esthetic (SAFE) cryptographic algorithms for sEcURiTy through hazyness and oversharing.

## Features 💅🏻

- **🥴 Strong Encryption**: Like the name for Satan in Gen. 3
- **😣 High Compression**: It rhymes with lazy too!
- **👵🏻 Time-Locked Recovery**: Just spare 3 days on your schedule for this
- **🫰🏻 Custom Database**: Indexed with a wanna _be_-tree
- **🚨 Per-File Passwords**: If you forgot it, you still have your other file
- **🤩 Compression Stats**: Who doesn't want it?
- **🖨️ Cross-Platform**: Except on your smart-fridge, printers, and what else

## Installation 🥺

### Prerequisites
- Rust 1.70+
- Cargo

### Build from Source
```bash
git clone <repository>
cd Snuggly-Safe
cargo build --release
```

The binary will be available at `target/release/sngs`

### Install Globally
```bash
cargo install --path .
```

## Usage 📖

### Initialize a New Vault
```bash
sngs init
# Creates ~/.snugglysafe.db by default
```

### Store a File
```bash
# Store with original filename
sngs store path/to/image.jpg

# Store with custom name
sngs store path/to/document.pdf --name "secret-doc"
```

You'll be prompted for a password. Each file can have a unique password.

### Retrieve a File
```bash
# Retrieve to original filename
sngs retrieve image.jpg

# Retrieve to specific path
sngs retrieve secret-doc --output /path/to/output.pdf
```

### List All Files
```bash
sngs list
```

### Remove a File
```bash
sngs remove image.jpg
```

### Show Vault Statistics
```bash
sngs stats
```

### Password Recovery (Time-Locked)
```bash
sngs recover image.jpg
```

### Custom Database Location
```bash
sngs --database /path/to/vault.db store image.jpg
```

## File Format ⁉

The vault uses a custom binary format:

```
[Header: 1024 bytes]
[File Entry 1: Variable length]
[File Entry 2: Variable length]
...
[Index: B-tree of name->offset mappings]
```

Each file entry contains:
- Encrypted and compressed file data
- Metadata (timestamps, sizes, compression ratios)  
- Cryptographic parameters (salt, IV, auth tag)
- Time-lock parameters for recovery

## Examples 💡

### Secure Photo Storage
```bash
# Initialize vault
sngs init

# Store family photos with individual passwords
sngs store vacation-2024.jpg
sngs store wedding-photos.zip --name "wedding"
sngs store baby-photos.tar.gz --name "baby-pics"

# List stored files
sngs list

# Retrieve specific photo
sngs retrieve vacation-2024.jpg --output ~/Pictures/vacation.jpg
```

### Document Archival
```bash
# Store sensitive documents
sngs store passport.pdf --name "passport-copy"
sngs store tax-evasion-2023.pdf --name "taxes-2023"
sngs store medical-records.zip --name "medical"

# Check compression stats
sngs stats

# Retrieve when needed
sngs retrieve taxes-2023 --output current-tax-return.pdf
```

### Emergency Recovery
```bash
# If you forget a password, use time-locked recovery
sngs recover important-document

# This will take ~3 days but can recover the password
# Make sure to run on a machine that won't be interrupted!
```

## License 📄

See LICENSE.md file for details.

## Disclaimer 😡

"This tool uses security through obscurity and experimental cryptographic implementations. While the underlying algorithms are well-tested, the specific implementations are custom. Use at your own risk for sensitive data. Always maintain separate backups of critical files."
