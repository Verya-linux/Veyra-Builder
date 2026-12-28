//! `veyra-builder` — build Veyra packages (.vapp / .vapply) from a project.
//!
//! A project is a directory containing `veyra.toml` and the application files.
//! The builder uses the `veyra-sdk` library to generate the application
//! manifest, pack the files into a deterministic TAR + Zstandard layer, and
//! write a signed or unsigned VAPP package.

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use veyra_core::error::{Result, VeyraError};
use veyra_sdk::{
    build_manifest, build_project, check_project, default_output_name, generate_key,
    init_project, inspect_package, load_project, parse_kind, write_package, BuildOptions,
};

#[derive(Parser)]
#[command(name = "veyra-builder", version, about = "Build Veyra packages")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new Veyra project in a directory.
    Init {
        /// Project directory (created if missing).
        dir: PathBuf,
        /// Application ID (reverse-DNS).
        #[arg(long)]
        id: String,
        /// Application name.
        #[arg(long)]
        name: String,
        /// Initial version.
        #[arg(long, default_value = "0.1.0")]
        version: String,
        /// Entrypoint command relative to the project root.
        #[arg(long, default_value = "bin/app")]
        entrypoint: String,
    },
    /// Build a package from a project directory.
    Build {
        /// Project directory containing veyra.toml.
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Package kind: portable or installable.
        #[arg(long)]
        kind: Option<String>,
        /// Output package path.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Ed25519 signing key in hex (32 bytes).
        #[arg(long)]
        key: Option<String>,
        /// Read the signing key from a file.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Key identifier recorded in the signature file.
        #[arg(long, default_value = "veyra-builder")]
        key_id: String,
        /// Normalize timestamps and ownership for reproducible output.
        #[arg(long)]
        reproducible: bool,
        /// Zstandard compression level (1-22).
        #[arg(long, default_value_t = 19)]
        zstd_level: i32,
    },
    /// Validate a project without building a package.
    Check {
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Inspect a built package.
    Inspect { package: PathBuf },
    /// Generate a new Ed25519 signing key pair.
    Keygen {
        /// Write the secret key (hex) to this file instead of printing it.
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Write the public key (hex) to this file.
        #[arg(long)]
        public_file: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("error [{}]: {err}", err.class());
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Init {
            dir,
            id,
            name,
            version,
            entrypoint,
        } => cmd_init(&dir, &id, &name, &version, &entrypoint),
        Commands::Build {
            dir,
            kind,
            output,
            key,
            key_file,
            key_id,
            reproducible,
            zstd_level,
        } => cmd_build(
            &dir,
            kind.as_deref(),
            output.as_deref(),
            key.as_deref(),
            key_file.as_deref(),
            &key_id,
            reproducible,
            zstd_level,
        ),
        Commands::Check { dir } => cmd_check(&dir),
        Commands::Inspect { package } => cmd_inspect(&package),
        Commands::Keygen {
            key_file,
            public_file,
        } => cmd_keygen(key_file.as_deref(), public_file.as_deref()),
    }
}

fn cmd_init(dir: &Path, id: &str, name: &str, version: &str, entrypoint: &str) -> Result<()> {
    let path = init_project(dir, id, name, version, entrypoint)?;
    println!("created {}", path.display());
    println!(
        "add your files under {}/ and run `veyra-builder build`",
        dir.display()
    );
    Ok(())
}

fn cmd_check(dir: &Path) -> Result<()> {
    let manifest = check_project(dir)?;
    println!("veyra.toml is valid");
    println!("id:      {}", manifest.id);
    println!("name:    {}", manifest.name);
    println!("version: {}", manifest.version);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_build(
    dir: &Path,
    kind_override: Option<&str>,
    output: Option<&Path>,
    key: Option<&str>,
    key_file: Option<&Path>,
    key_id: &str,
    reproducible: bool,
    zstd_level: i32,
) -> Result<()> {
    // Validate the project early so errors point at veyra.toml.
    let project = load_project(dir)?;
    let _ = build_manifest(&project)?;

    let kind = match kind_override {
        Some(k) => Some(parse_kind(k)?),
        None => None,
    };

    let signing_key_hex = match (key, key_file) {
        (Some(k), _) => Some(k.to_string()),
        (None, Some(path)) => Some(
            std::fs::read_to_string(path)
                .map_err(|source| VeyraError::Io {
                    path: path.to_path_buf(),
                    source,
                })?
                .trim()
                .to_string(),
        ),
        (None, None) => None,
    };

    let options = BuildOptions {
        kind,
        signing_key_hex,
        key_id: key_id.to_string(),
        reproducible,
        zstd_level,
    };
    let built = build_project(dir, &options)?;

    let out_path = output
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from(default_output_name(&built.package)));
    write_package(&built, &out_path)?;

    println!(
        "built {} ({} bytes, sha256 {})",
        out_path.display(),
        built.bytes.len(),
        built.sha256
    );
    Ok(())
}

fn cmd_inspect(package: &Path) -> Result<()> {
    let summary = inspect_package(package)?;
    println!("id:            {}", summary.id);
    println!("name:          {}", summary.name);
    println!("version:       {}", summary.version);
    println!("kind:          {:?}", summary.kind);
    println!("architecture:  {}", summary.architectures.join(", "));
    println!("layers:        {}", summary.layers);
    println!("signatures:    {}", summary.signatures);
    println!("files:         {}", summary.files.len());
    for path in &summary.files {
        println!("  - {path}");
    }
    Ok(())
}

fn cmd_keygen(key_file: Option<&Path>, public_file: Option<&Path>) -> Result<()> {
    let key = generate_key();
    match key_file {
        Some(path) => {
            std::fs::write(path, format!("{}\n", key.signing_key_hex)).map_err(|source| {
                VeyraError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
            println!("wrote signing key to {}", path.display());
        }
        None => {
            println!("signing_key: {}", key.signing_key_hex);
        }
    }
    match public_file {
        Some(path) => {
            std::fs::write(path, format!("{}\n", key.verifying_key_hex)).map_err(|source| {
                VeyraError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
            println!("wrote public key to {}", path.display());
        }
        None => {
            println!("public_key:  {}", key.verifying_key_hex);
        }
    }
    println!("key_id:      {}", key.key_id);
    Ok(())
}
