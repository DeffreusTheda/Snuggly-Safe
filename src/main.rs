use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod crypto;
mod database;
mod storage;

use database::VaultDatabase;

#[derive(Parser)]
#[command(name = "sngs")]
#[command(about = "A secure media vault with time-locked recovery")]
#[command(version = "1.0")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    
    #[arg(short, long, help = "Path to vault database file")]
    database: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Store a file in the vault
    Store {
        #[arg(help = "File to store")]
        file: PathBuf,
        #[arg(short, long, help = "Custom name for stored file")]
        name: Option<String>,
    },
    /// Retrieve a file from the vault
    Retrieve {
        #[arg(help = "Name of file to retrieve")]
        name: String,
        #[arg(short, long, help = "Output file path")]
        output: Option<PathBuf>,
    },
    /// List all files in the vault
    List,
    /// Remove a file from the vault
    Remove {
        #[arg(help = "Name of file to remove")]
        name: String,
    },
    /// Recover password for a file (time-locked, may take days)
    Recover {
        #[arg(help = "Name of file to recover password for")]
        name: String,
    },
    /// Initialize a new vault
    Init,
    /// Show vault statistics
    Stats,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    
    let db_path = cli.database.unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".snugglysafe.db")
    });
    
    match cli.command {
        Commands::Init => {
            VaultDatabase::create(&db_path)?;
            println!("✅ Vault initialized at: {}", db_path.display());
        }
        Commands::Store { file, name } => {
            let mut db = VaultDatabase::open(&db_path)?;
            let stored_name = storage::store_file(&mut db, &file, name.as_deref())?;
            println!("✅ File stored as: {}", stored_name);
        }
        Commands::Retrieve { name, output } => {
            let mut db = VaultDatabase::open(&db_path)?;
            let output_path = storage::retrieve_file(&mut db, &name, output.as_deref())?;
            println!("✅ File retrieved to: {}", output_path.display());
        }
        Commands::List => {
            let db = VaultDatabase::open(&db_path)?;
            storage::list_files(&db)?;
        }
        Commands::Remove { name } => {
            let mut db = VaultDatabase::open(&db_path)?;
            storage::remove_file(&mut db, &name)?;
            println!("✅ File '{}' removed", name);
        }
        Commands::Recover { name } => {
            let db = VaultDatabase::open(&db_path)?;
            let password = storage::recover_password(&db, &name)?;
            println!("🔓 Recovered password: {}", password);
        }
        Commands::Stats => {
            let db = VaultDatabase::open(&db_path)?;
            storage::show_stats(&db)?;
        }
    }
    
    Ok(())
}
