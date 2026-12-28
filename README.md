# Veyra-Builder

Build Veyra packages (`.vapp` / `.vapply`) from a project directory.

Veyra-Builder is the developer-facing build tool for the
[Veyra](https://github.com/Verya-linux/Veyra) universal Linux application
runtime. It reads a `veyra.toml` project file, generates the application
manifest, packs the files into a deterministic TAR + Zstandard layer, and
writes a signed or unsigned VAPP package.

---

## Installation

```
cargo install --git https://github.com/Verya-linux/Veyra-Builder
```

Or build from source:

```
git clone https://github.com/Verya-linux/Veyra-Builder
cd Veyra-Builder
cargo build --release
```

---

## Quick start

```
# Create a new project
veyra-builder init ./my-app --id org.example.MyApp --name "My App" --version 0.1.0 --entrypoint bin/my-app

# Add your files under ./my-app/bin/ and ./my-app/share/

# Validate the project
veyra-builder check ./my-app

# Build a portable package
veyra-builder build ./my-app --output my-app.vapp

# Build an installable package
veyra-builder build ./my-app --kind installable --output my-app.vapply

# Generate a signing key pair
veyra-builder keygen --key-file ./key.hex --public-file ./key.pub.hex

# Build and sign
veyra-builder build ./my-app --kind installable --key-file ./key.hex --output my-app.vapply

# Inspect the result
veyra-builder inspect my-app.vapply
```

---

## Project file (`veyra.toml`)

```toml
[package]
id = "org.example.Hello"
name = "Hello"
version = "1.0.0"
description = "A minimal Veyra application"
architecture = ["x86_64", "aarch64"]
kind = "portable"            # portable | installable

[runtime]
id = "org.veyra.Platform"
version = "1.0"
mode = "shared"              # shared | bundled | hybrid
modules = ["base"]           # optional

[execution]
default = "sandbox"
supported = ["sandbox", "portable"]

[entrypoint]
command = "bin/hello"
arguments = []

[permissions]
network = { internet = "deny", local_network = "deny" }
display = { wayland = "ask", x11 = "ask" }
audio = { playback = "ask", recording = "deny" }
devices = { camera = "deny", usb = "deny", gpu = "deny" }
process = { limited_process = "deny" }

[[permissions.filesystem]]
path = "xdg:documents"
access = ["read", "write"]
state = "ask"

[metadata]
homepage = "https://example.org"
license = "Apache-2.0"
maintainer = "Example <dev@example.org>"
categories = ["Utility"]

[desktop]
entry = "share/applications/hello.desktop"
icon = "share/icons/hello.png"
mime_types = ["text/plain"]

[update]
policy = "notify"
channel = "stable"

[build]
include = ["bin/**", "share/**"]
exclude = ["*.md"]
```

### `[build]` section

| Field | Description |
|---|---|
| `include` | Glob patterns relative to the project root. If empty, all files are included. |
| `exclude` | Glob patterns to exclude. |
| `assets` | Map of source path to package path for extra files. |

`veyra.toml`, `target/`, and `.git/` are always excluded.

---

## Commands

| Command | Description |
|---|---|
| `veyra-builder init <dir>` | Create a new project with a starter `veyra.toml` |
| `veyra-builder check [dir]` | Validate `veyra.toml` and the generated manifest |
| `veyra-builder build [dir]` | Build a `.vapp` or `.vapply` package |
| `veyra-builder inspect <package>` | Show package metadata and file list |
| `veyra-builder keygen` | Generate a new Ed25519 signing key pair |

### `build` options

| Option | Description |
|---|---|
| `--kind portable\|installable` | Override the package kind from `veyra.toml` |
| `--output <path>` | Output package path |
| `--key <hex>` | Ed25519 signing key in hex (32 bytes) |
| `--key-file <path>` | Read the signing key from a file |
| `--key-id <id>` | Key identifier recorded in the signature |
| `--reproducible` | Mark the build as reproducible |
| `--zstd-level <1-22>` | Zstandard compression level (default 19) |

---

## Relationship to Veyra

Veyra-Builder is a thin CLI over the Veyra developer SDK (`veyra-sdk`), which
builds on `veyra-core`, `veyra-manifest`, `veyra-package`, and `veyra-runtime`.
It produces packages that conform to the
[Veyra Package Format Specification](https://github.com/Verya-linux/Veyra/blob/main/docs/specification/package-format.md).

The SDK can also be used directly from Rust:

```rust
use veyra_sdk::{build_project, BuildOptions};

let built = build_project(std::path::Path::new("./my-app"), &BuildOptions::default())?;
std::fs::write("my-app.vapp", &built.bytes)?;
```

---

## License

Apache License 2.0. See [LICENSE](LICENSE).
