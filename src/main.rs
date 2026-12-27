//! `veyra-builder` — build Veyra packages (.vapp / .vapply) from a project.
//!
//! A project is a directory containing `veyra.toml` and the application files.
//! The builder generates `manifests/application.json`, packs the files into a
//! deterministic TAR + Zstandard layer, and writes a signed or unsigned VAPP
//! package.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

use veyra_core::error::{Result, VeyraError};
use veyra_core::hash::sha256_bytes;
use veyra_manifest::permissions::{
    Access, AudioPermissions, DevicePermissions, DisplayPermissions, FilesystemGrant,
    IpcPermissions, NetworkPermissions, PermissionState, Permissions, ProcessPermissions,
};
use veyra_manifest::{
    ApplicationManifest, Desktop, Entrypoint, Execution, ExecutionMode, Metadata,
    RuntimeMode, RuntimeRequirement, Update,
};
use veyra_package::{
    make_layer_entry, Archive, BuildMetadata, Package, PackageDescriptor, PackageKind,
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
    }
}

// ---------------------------------------------------------------------------
// Project file (veyra.toml)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProjectFile {
    package: PackageSection,
    #[serde(default)]
    runtime: Option<RuntimeSection>,
    #[serde(default)]
    execution: Option<ExecutionSection>,
    #[serde(default)]
    entrypoint: Option<EntrypointSection>,
    #[serde(default)]
    permissions: Option<PermissionsSection>,
    #[serde(default)]
    metadata: Option<MetadataSection>,
    #[serde(default)]
    desktop: Option<DesktopSection>,
    #[serde(default)]
    update: Option<UpdateSection>,
    #[serde(default)]
    build: BuildSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PackageSection {
    id: String,
    name: String,
    version: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    architecture: Vec<String>,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RuntimeSection {
    id: String,
    version: String,
    #[serde(default = "default_runtime_mode")]
    mode: String,
    #[serde(default)]
    modules: Vec<String>,
    #[serde(default)]
    profile: Option<String>,
}

fn default_runtime_mode() -> String {
    "shared".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExecutionSection {
    #[serde(default = "default_execution_mode")]
    default: String,
    #[serde(default)]
    supported: Vec<String>,
}

fn default_execution_mode() -> String {
    "sandbox".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EntrypointSection {
    command: String,
    #[serde(default)]
    arguments: Vec<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PermissionsSection {
    #[serde(default)]
    network: Option<NetworkSection>,
    #[serde(default)]
    filesystem: Vec<FilesystemSection>,
    #[serde(default)]
    display: Option<DisplaySection>,
    #[serde(default)]
    audio: Option<AudioSection>,
    #[serde(default)]
    devices: Option<DeviceSection>,
    #[serde(default)]
    ipc: Option<IpcSection>,
    #[serde(default)]
    process: Option<ProcessSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NetworkSection {
    #[serde(default = "default_deny")]
    internet: String,
    #[serde(default = "default_deny")]
    local_network: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DisplaySection {
    #[serde(default = "default_deny")]
    wayland: String,
    #[serde(default = "default_deny")]
    x11: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AudioSection {
    #[serde(default = "default_deny")]
    playback: String,
    #[serde(default = "default_deny")]
    recording: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceSection {
    #[serde(default = "default_deny")]
    camera: String,
    #[serde(default = "default_deny")]
    usb: String,
    #[serde(default = "default_deny")]
    gpu: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IpcSection {
    #[serde(default)]
    dbus: Vec<String>,
    #[serde(default)]
    unix_socket: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProcessSection {
    #[serde(default = "default_deny")]
    limited_process: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FilesystemSection {
    path: String,
    #[serde(default)]
    access: Vec<String>,
    #[serde(default = "default_deny")]
    state: String,
}

fn default_deny() -> String {
    "deny".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MetadataSection {
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    maintainer: Option<String>,
    #[serde(default)]
    execution_reason: Option<String>,
    #[serde(default)]
    categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DesktopSection {
    #[serde(default)]
    entry: Option<String>,
    #[serde(default)]
    icon: Option<String>,
    #[serde(default)]
    mime_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UpdateSection {
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    channel: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BuildSection {
    /// Glob-like include patterns relative to the project root.
    #[serde(default)]
    include: Vec<String>,
    /// Glob-like exclude patterns relative to the project root.
    #[serde(default)]
    exclude: Vec<String>,
    /// Extra files to copy into the package (source path -> package path).
    #[serde(default)]
    assets: BTreeMap<String, String>,
}

fn load_project(dir: &Path) -> Result<ProjectFile> {
    let path = dir.join("veyra.toml");
    let text = std::fs::read_to_string(&path).map_err(|source| VeyraError::Io {
        path: path.clone(),
        source,
    })?;
    let project: ProjectFile = toml::from_str(&text)
        .map_err(|e| VeyraError::Validation(format!("invalid veyra.toml: {e}")))?;
    Ok(project)
}

fn parse_state(s: &str) -> Result<PermissionState> {
    match s {
        "allow" => Ok(PermissionState::Allow),
        "deny" => Ok(PermissionState::Deny),
        "ask" => Ok(PermissionState::Ask),
        other => Err(VeyraError::Validation(format!(
            "invalid permission state '{other}'; expected allow, deny, or ask"
        ))),
    }
}

fn parse_access(s: &str) -> Result<Access> {
    match s {
        "read" => Ok(Access::Read),
        "write" => Ok(Access::Write),
        "execute" => Ok(Access::Execute),
        other => Err(VeyraError::Validation(format!(
            "invalid filesystem access '{other}'; expected read, write, or execute"
        ))),
    }
}

fn parse_execution_mode(s: &str) -> Result<ExecutionMode> {
    match s {
        "sandbox" => Ok(ExecutionMode::Sandbox),
        "portable" => Ok(ExecutionMode::Portable),
        other => Err(VeyraError::Validation(format!(
            "invalid execution mode '{other}'; expected sandbox or portable"
        ))),
    }
}

fn parse_runtime_mode(s: &str) -> Result<RuntimeMode> {
    match s {
        "shared" => Ok(RuntimeMode::Shared),
        "bundled" => Ok(RuntimeMode::Bundled),
        "hybrid" => Ok(RuntimeMode::Hybrid),
        other => Err(VeyraError::Validation(format!(
            "invalid runtime mode '{other}'; expected shared, bundled, or hybrid"
        ))),
    }
}

fn parse_kind(s: &str) -> Result<PackageKind> {
    match s {
        "portable" => Ok(PackageKind::Portable),
        "installable" => Ok(PackageKind::Installable),
        other => Err(VeyraError::Validation(format!(
            "invalid package kind '{other}'; expected portable or installable"
        ))),
    }
}

fn build_manifest(project: &ProjectFile) -> Result<ApplicationManifest> {
    let pkg = &project.package;

    let runtime = match &project.runtime {
        Some(r) => RuntimeRequirement {
            id: r.id.clone(),
            version: r.version.clone(),
            mode: parse_runtime_mode(&r.mode)?,
            modules: if r.modules.is_empty() {
                None
            } else {
                Some(r.modules.clone())
            },
            profile: r.profile.clone(),
        },
        None => RuntimeRequirement {
            id: "org.veyra.Platform".to_string(),
            version: "1.0".to_string(),
            mode: RuntimeMode::Shared,
            modules: None,
            profile: None,
        },
    };

    let execution = match &project.execution {
        Some(e) => {
            let default = parse_execution_mode(&e.default)?;
            let supported = if e.supported.is_empty() {
                vec![default]
            } else {
                e.supported
                    .iter()
                    .map(|s| parse_execution_mode(s))
                    .collect::<Result<Vec<_>>>()?
            };
            Execution { default, supported }
        }
        None => Execution {
            default: ExecutionMode::Sandbox,
            supported: vec![ExecutionMode::Sandbox, ExecutionMode::Portable],
        },
    };

    let entrypoint = match &project.entrypoint {
        Some(ep) => Entrypoint {
            command: ep.command.clone(),
            arguments: if ep.arguments.is_empty() {
                None
            } else {
                Some(ep.arguments.clone())
            },
            name: ep.name.clone(),
            description: ep.description.clone(),
            permissions: None,
        },
        None => Entrypoint {
            command: "bin/app".to_string(),
            arguments: None,
            name: None,
            description: None,
            permissions: None,
        },
    };

    let permissions = match &project.permissions {
        Some(p) => {
            let network = p
                .network
                .as_ref()
                .map(|n| -> Result<NetworkPermissions> {
                    Ok(NetworkPermissions {
                        internet: parse_state(&n.internet)?,
                        local_network: parse_state(&n.local_network)?,
                    })
                })
                .transpose()?
                .unwrap_or_default();
            let display = p
                .display
                .as_ref()
                .map(|d| -> Result<DisplayPermissions> {
                    Ok(DisplayPermissions {
                        wayland: parse_state(&d.wayland)?,
                        x11: parse_state(&d.x11)?,
                    })
                })
                .transpose()?
                .unwrap_or_default();
            let audio = p
                .audio
                .as_ref()
                .map(|a| -> Result<AudioPermissions> {
                    Ok(AudioPermissions {
                        playback: parse_state(&a.playback)?,
                        recording: parse_state(&a.recording)?,
                    })
                })
                .transpose()?;
            let devices = p
                .devices
                .as_ref()
                .map(|d| -> Result<DevicePermissions> {
                    Ok(DevicePermissions {
                        camera: parse_state(&d.camera)?,
                        usb: parse_state(&d.usb)?,
                        gpu: parse_state(&d.gpu)?,
                    })
                })
                .transpose()?
                .unwrap_or_default();
            let ipc = p.ipc.as_ref().map(|i| IpcPermissions {
                dbus: i.dbus.clone(),
                unix_socket: i.unix_socket.clone(),
            });
            let process = p
                .process
                .as_ref()
                .map(|pr| -> Result<ProcessPermissions> {
                    Ok(ProcessPermissions {
                        limited_process: parse_state(&pr.limited_process)?,
                    })
                })
                .transpose()?;
            let filesystem = p
                .filesystem
                .iter()
                .map(|g| -> Result<FilesystemGrant> {
                    Ok(FilesystemGrant {
                        path: g.path.clone(),
                        access: g
                            .access
                            .iter()
                            .map(|a| parse_access(a))
                            .collect::<Result<Vec<_>>>()?,
                        state: parse_state(&g.state)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Some(Permissions {
                schema: Some(veyra_manifest::permissions::SCHEMA.to_string()),
                network,
                filesystem,
                display,
                audio,
                devices,
                ipc,
                process,
            })
        }
        None => None,
    };

    let metadata = project.metadata.as_ref().map(|m| Metadata {
        homepage: m.homepage.clone(),
        license: m.license.clone(),
        maintainer: m.maintainer.clone(),
        execution_reason: m.execution_reason.clone(),
        categories: if m.categories.is_empty() {
            None
        } else {
            Some(m.categories.clone())
        },
        extra: Default::default(),
    });

    let desktop = project.desktop.as_ref().map(|d| Desktop {
        entry: d.entry.clone(),
        icon: d.icon.clone(),
        mime_types: if d.mime_types.is_empty() {
            None
        } else {
            Some(d.mime_types.clone())
        },
    });

    let update = project.update.as_ref().map(|u| Update {
        policy: u.policy.clone(),
        channel: u.channel.clone(),
    });

    let architecture = if pkg.architecture.is_empty() {
        vec!["x86_64".to_string()]
    } else {
        pkg.architecture.clone()
    };

    Ok(ApplicationManifest {
        schema: veyra_manifest::SCHEMA.to_string(),
        id: pkg.id.clone(),
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        description: pkg.description.clone(),
        architecture,
        runtime,
        execution,
        entrypoint,
        entrypoints: None,
        permissions,
        metadata,
        desktop,
        update,
        extra: Default::default(),
    })
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn cmd_init(dir: &Path, id: &str, name: &str, version: &str, entrypoint: &str) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|source| VeyraError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let toml = format!(
        r#"[package]
id = "{id}"
name = "{name}"
version = "{version}"
description = "{name}"
architecture = ["x86_64", "aarch64"]
kind = "portable"

[runtime]
id = "org.veyra.Platform"
version = "1.0"
mode = "shared"

[execution]
default = "sandbox"
supported = ["sandbox", "portable"]

[entrypoint]
command = "{entrypoint}"

[permissions]
network = {{ internet = "deny", local_network = "deny" }}
display = {{ wayland = "ask", x11 = "ask" }}
devices = {{ camera = "deny", usb = "deny", gpu = "deny" }}

[metadata]
license = "Apache-2.0"
categories = ["Utility"]

[build]
include = ["bin/**", "share/**"]
exclude = ["*.md"]
"#
    );
    let path = dir.join("veyra.toml");
    std::fs::write(&path, toml).map_err(|source| VeyraError::Io {
        path: path.clone(),
        source,
    })?;
    println!("created {}", path.display());
    println!("add your files under {}/ and run `veyra-builder build`", dir.display());
    Ok(())
}

fn cmd_check(dir: &Path) -> Result<()> {
    let project = load_project(dir)?;
    let manifest = build_manifest(&project)?;
    manifest.validate()?;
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
    let project = load_project(dir)?;
    let manifest = build_manifest(&project)?;
    manifest.validate()?;

    let kind = match kind_override {
        Some(k) => parse_kind(k)?,
        None => match &project.package.kind {
            Some(k) => parse_kind(k)?,
            None => PackageKind::Portable,
        },
    };

    // Collect files.
    let mut layer = Archive::default();
    let include = &project.build.include;
    let exclude = &project.build.exclude;

    for entry in walkdir::WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(dir)
            .map_err(|e| VeyraError::Other(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "veyra.toml" || rel.starts_with("target/") || rel.starts_with(".git/") {
            continue;
        }
        if !include.is_empty() && !include.iter().any(|p| glob_match(p, &rel)) {
            continue;
        }
        if exclude.iter().any(|p| glob_match(p, &rel)) {
            continue;
        }
        let data = std::fs::read(entry.path()).map_err(|source| VeyraError::Io {
            path: entry.path().to_path_buf(),
            source,
        })?;
        let mode = if rel.starts_with("bin/") { 0o755 } else { 0o644 };
        layer.insert_file(rel, data, mode);
    }

    // Extra assets.
    for (src, dst) in &project.build.assets {
        let src_path = dir.join(src);
        let data = std::fs::read(&src_path).map_err(|source| VeyraError::Io {
            path: src_path.clone(),
            source,
        })?;
        layer.insert_file(dst.clone(), data, 0o644);
    }

    if layer.entries.is_empty() {
        return Err(VeyraError::Validation(
            "no files matched the build include patterns".to_string(),
        ));
    }

    let mut layer_bytes = Vec::new();
    layer.write_zstd(&mut layer_bytes, zstd_level)?;
    let layer_entry = make_layer_entry("application", "layers/application.tar.zst", &layer_bytes);

    let descriptor = PackageDescriptor {
        schema: veyra_package::PACKAGE_SCHEMA.to_string(),
        kind,
        id: manifest.id.clone(),
        version: manifest.version.clone(),
        architecture: manifest.architecture.clone(),
        created: Some(veyra_core::time::now_rfc3339()),
        build: Some(BuildMetadata {
            builder: Some(format!("veyra-builder {}", env!("CARGO_PKG_VERSION"))),
            built_at: Some(veyra_core::time::now_rfc3339()),
            source: None,
            revision: None,
            zstd_level: Some(zstd_level),
            reproducible: Some(reproducible),
            attestation: None,
            extra: Default::default(),
        }),
        validity: None,
        layers: vec![layer_entry],
        extra: Default::default(),
    };

    let mut files = BTreeMap::new();
    files.insert("layers/application.tar.zst".to_string(), layer_bytes);
    if let Some(perms) = &manifest.permissions {
        let json = serde_json::to_string_pretty(perms)
            .map_err(|e| VeyraError::Other(e.to_string()))?;
        files.insert("metadata/permissions.json".to_string(), json.into_bytes());
    }

    let mut package = Package::build(descriptor, manifest, files)?;

    let key_hex = match (key, key_file) {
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
    if let Some(hex_key) = key_hex {
        let signing_key = veyra_package::parse_signing_key(&hex_key)?;
        package = package.sign(&signing_key, key_id, Some(veyra_core::time::now_rfc3339()))?;
    }

    let out_path = output.map(|p| p.to_path_buf()).unwrap_or_else(|| {
        PathBuf::from(format!(
            "{}-{}.{}",
            package.descriptor.id,
            package.descriptor.version,
            kind.extension()
        ))
    });
    let bytes = package.to_bytes()?;
    std::fs::write(&out_path, &bytes).map_err(|source| VeyraError::Io {
        path: out_path.clone(),
        source,
    })?;

    println!(
        "built {} ({} bytes, sha256 {})",
        out_path.display(),
        bytes.len(),
        sha256_bytes(&bytes)
    );
    Ok(())
}

fn cmd_inspect(package: &Path) -> Result<()> {
    let pkg = Package::open(package)?;
    println!("id:            {}", pkg.descriptor.id);
    println!("name:          {}", pkg.manifest.name);
    println!("version:       {}", pkg.descriptor.version);
    println!("kind:          {:?}", pkg.descriptor.kind);
    println!("architecture:  {}", pkg.descriptor.architecture.join(", "));
    println!("layers:        {}", pkg.descriptor.layers.len());
    println!("signatures:    {}", pkg.signatures.len());
    let content = pkg.extract_layers()?;
    println!("files:         {}", content.files.len());
    for path in content.files.keys() {
        println!("  - {path}");
    }
    Ok(())
}

/// Simple glob matcher supporting `*`, `**`, and `?`.
fn glob_match(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let segs: Vec<&str> = path.split('/').collect();
    match_segments(&pat, &segs)
}

fn match_segments(pat: &[&str], segs: &[&str]) -> bool {
    if pat.is_empty() {
        return segs.is_empty();
    }
    if pat[0] == "**" {
        // `**` matches zero or more segments.
        if match_segments(&pat[1..], segs) {
            return true;
        }
        if !segs.is_empty() {
            return match_segments(pat, &segs[1..]);
        }
        return false;
    }
    if segs.is_empty() {
        return false;
    }
    if match_segment(pat[0], segs[0]) {
        match_segments(&pat[1..], &segs[1..])
    } else {
        false
    }
}

fn match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 0..p.len() {
        if p[i] == '*' {
            dp[i + 1][0] = dp[i][0];
        }
        for j in 0..t.len() {
            if p[i] == '*' {
                dp[i + 1][j + 1] = dp[i][j + 1] || dp[i + 1][j];
            } else if p[i] == '?' || p[i] == t[j] {
                dp[i + 1][j + 1] = dp[i][j];
            }
        }
    }
    dp[p.len()][t.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching() {
        assert!(glob_match("bin/**", "bin/app"));
        assert!(glob_match("bin/**", "bin/sub/app"));
        assert!(glob_match("*.md", "README.md"));
        assert!(!glob_match("*.md", "docs/README.md"));
        assert!(glob_match("**/*.md", "docs/README.md"));
        assert!(glob_match("share/*.txt", "share/a.txt"));
        assert!(!glob_match("share/*.txt", "share/sub/a.txt"));
    }

    #[test]
    fn manifest_from_project() {
        let project = ProjectFile {
            package: PackageSection {
                id: "org.example.Demo".to_string(),
                name: "Demo".to_string(),
                version: "1.0.0".to_string(),
                description: Some("Demo app".to_string()),
                architecture: vec!["x86_64".to_string()],
                kind: Some("portable".to_string()),
            },
            runtime: Some(RuntimeSection {
                id: "org.veyra.Platform".to_string(),
                version: "1.0".to_string(),
                mode: "shared".to_string(),
                modules: vec!["base".to_string()],
                profile: None,
            }),
            execution: Some(ExecutionSection {
                default: "sandbox".to_string(),
                supported: vec!["sandbox".to_string(), "portable".to_string()],
            }),
            entrypoint: Some(EntrypointSection {
                command: "bin/demo".to_string(),
                arguments: Vec::new(),
                name: None,
                description: None,
            }),
            permissions: Some(PermissionsSection {
                network: Some(NetworkSection {
                    internet: "deny".to_string(),
                    local_network: "deny".to_string(),
                }),
                filesystem: vec![FilesystemSection {
                    path: "xdg:documents".to_string(),
                    access: vec!["read".to_string()],
                    state: "ask".to_string(),
                }],
                display: Some(DisplaySection {
                    wayland: "ask".to_string(),
                    x11: "ask".to_string(),
                }),
                audio: None,
                devices: Some(DeviceSection {
                    camera: "deny".to_string(),
                    usb: "deny".to_string(),
                    gpu: "deny".to_string(),
                }),
                ipc: None,
                process: None,
            }),
            metadata: Some(MetadataSection {
                homepage: None,
                license: Some("Apache-2.0".to_string()),
                maintainer: None,
                execution_reason: None,
                categories: vec!["Utility".to_string()],
            }),
            desktop: None,
            update: None,
            build: BuildSection::default(),
        };
        let manifest = build_manifest(&project).unwrap();
        manifest.validate().unwrap();
        assert_eq!(manifest.id, "org.example.Demo");
        assert_eq!(manifest.permissions.as_ref().unwrap().filesystem.len(), 1);
    }
}
