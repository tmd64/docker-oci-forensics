# Docker OCI Forensics

A Rust command-line tool for analyzing Docker/OCI filesystem layers:

- reconstructing the final filesystem;
- handling additions, overwrites, whiteouts, and opaque whiteouts;
- finding file versions that are no longer current;
- exporting JSON and CSV reports;
- recovering old payloads from the original TAR layer with SHA-256 verification.

## Repository layout

    src/rust_analyzer/
      Cargo.toml
      src/main.rs
      tests/cli_smoke.rs
    dataset/dataset/real/samples/
    dataset/dataset/real/reports/report.xlsx
    docs/APIs.md

## Requirements

- Rust stable and Cargo.
- Windows 10/11, Linux, or WSL2.
- A local OCI Image Layout.
- Skopeo is optional and is only needed to convert registry images or Docker
  archives to OCI Layout.

Install Rust on Linux/WSL2:

    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
    source "$HOME/.cargo/env"

On Windows, install rustup-init.exe from the official Rust website and restart
PowerShell.

## Build and test

From <code>src/rust_analyzer</code>:

    cargo build --release
    cargo test

The binaries are created at:

- Windows: <code>target/release/oci-forensics-rust.exe</code>
- Linux/WSL2: <code>target/release/oci-forensics-rust</code>

The current test suite contains five unit tests and two CLI smoke tests.
## Input

The Rust tool accepts a local OCI Image Layout:

    layout/
      oci-layout
      index.json
      blobs/sha256/<digest>

Sample input:

    dataset/dataset/real/samples/R002/layout

The tool does not directly read registry references, Docker archives, or Docker
Engine images. Convert them first, for example with Skopeo:

    skopeo copy docker://docker.io/library/alpine:3.20 oci:./alpine-oci:alpine

## Usage

### Windows

    Set-Location 'D:\Project 1\code\src\rust_analyzer'
    .\target\release\oci-forensics-rust.exe analyze '..\..\dataset\dataset\real\samples\R002\layout' --platform linux/amd64 --json '..\..\output\analysis.json' --csv '..\..\output\analysis.csv'

### Linux/WSL2

    cd '/path/to/Project 1/code/src/rust_analyzer'
    ./target/release/oci-forensics-rust analyze ../../dataset/dataset/real/samples/R002/layout --platform linux/amd64 --json ../../output/analysis.json --csv ../../output/analysis.csv

CLI syntax:

    oci-forensics-rust analyze LAYOUT [--platform PLATFORM] [--json OUT] [--csv OUT] [--quiet]
    oci-forensics-rust recover LAYOUT --platform PLATFORM --version-id ID --output OUT

The default platform is <code>linux/amd64</code>.

## Output

The JSON report contains:

    schema_version
    status
    manifest_digest
    platform
    layers
    tar_entries
    tar_entries_by_layer
    regular_versions
    residual_count
    findings
    final_filesystem
    warnings

The residual CSV contains:

    version_id,original_path,layer_index,tar_entry_index,content_sha256,size,retirement_reason

The <code>version_id</code> format is <code>L01:E080</code>. Use the ID from
<code>findings</code> when recovering a file.

## Recovery

Windows PowerShell:

    .\target\release\oci-forensics-rust.exe recover '..\..\dataset\dataset\real\samples\R002\layout' --platform linux/amd64 --version-id 'L01:E080' --output '..\..\output\recovered.bin'

Linux/WSL2:

    ./target/release/oci-forensics-rust recover ../../dataset/dataset/real/samples/R002/layout --platform linux/amd64 --version-id L01:E080 --output ../../output/recovered.bin

The tool refuses to overwrite an existing output and verifies the recovered
payload SHA-256 before completing.
## Benchmark

The consolidated 150-image report is stored at:

    dataset/dataset/real/reports/report.xlsx

The current report records 150/150 Rust results matching ground truth.

## Limitations

- Only local OCI Image Layout input is supported.
- <code>--image</code>, <code>--ref</code>, <code>--help</code>, and
  <code>--version</code> are not implemented in the current Rust CLI.
- Existing recovery output files are never overwritten.
- Layer media types other than TAR, gzip, or zstd may be rejected.
- The current Rust implementation is organized in <code>src/main.rs</code>;
  the CLI binary is the primary integration interface.

API documentation: [docs/APIs.md](docs/APIs.md).
