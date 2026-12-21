# Docker OCI Forensics

Công cụ Rust phân tích các filesystem layer của Docker/OCI Image để:

- tái dựng filesystem cuối;
- xử lý thêm, ghi đè, whiteout và opaque whiteout;
- tìm các phiên bản file không còn hiện hành;
- xuất JSON/CSV;
- khôi phục payload cũ từ TAR layer và kiểm tra SHA-256.

Repository: [tmd64/docker-oci-forensics](https://github.com/tmd64/docker-oci-forensics)

## Cấu trúc chính

    src/rust_analyzer/
      Cargo.toml
      src/main.rs
      tests/cli_smoke.rs
    dataset/dataset/real/samples/
    dataset/dataset/real/reports/report.xlsx
    docs/APIs.md

## Yêu cầu

- Rust stable và Cargo.
- Windows 10/11, Linux hoặc WSL2.
- OCI Image Layout cục bộ.
- Skopeo chỉ cần khi muốn chuyển registry/Docker archive sang OCI Layout.

Cài Rust trên Linux/WSL2:

    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
    source "$HOME/.cargo/env"

Trên Windows, cài rustup-init.exe từ trang Rust chính thức rồi mở lại
PowerShell.

## Build và test

Từ thư mục src/rust_analyzer:

    cargo build --release
    cargo test

Binary:

- Windows: <code>target/release/oci-forensics-rust.exe</code>
- Linux/WSL2: <code>target/release/oci-forensics-rust</code>

Bộ test hiện tại gồm 5 unit test và 2 CLI smoke test.

## Input

Tool Rust nhận trực tiếp một OCI Image Layout:

    layout/
      oci-layout
      index.json
      blobs/sha256/<digest>

Sample:

    dataset/dataset/real/samples/R002/layout

Tool không tự đọc registry, Docker archive hoặc Docker Engine image. Có thể
chuyển đổi trước bằng Skopeo:

    skopeo copy docker://docker.io/library/alpine:3.20 oci:./alpine-oci:alpine

## Sử dụng

### Phân tích trên Windows

    Set-Location 'D:\Project 1\code\src\rust_analyzer'
    .\target\release\oci-forensics-rust.exe analyze '..\..\dataset\dataset\real\samples\R002\layout' --platform linux/amd64 --json '..\..\output\analysis.json' --csv '..\..\output\analysis.csv'

### Phân tích trên Linux/WSL2

    cd '/path/to/Project 1/code/src/rust_analyzer'
    ./target/release/oci-forensics-rust analyze ../../dataset/dataset/real/samples/R002/layout --platform linux/amd64 --json ../../output/analysis.json --csv ../../output/analysis.csv

Syntax:

    oci-forensics-rust analyze LAYOUT [--platform PLATFORM] [--json OUT] [--csv OUT] [--quiet]
    oci-forensics-rust recover LAYOUT --platform PLATFORM --version-id ID --output OUT

Platform mặc định là <code>linux/amd64</code>.

## Output

JSON gồm các trường chính:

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

CSV residual gồm:

    version_id,original_path,layer_index,tar_entry_index,content_sha256,size,retirement_reason

<code>version_id</code> có dạng <code>L01:E080</code>. Lấy ID này từ
<code>findings</code> để recover.

## Recover

Windows PowerShell:

    .\target\release\oci-forensics-rust.exe recover '..\..\dataset\dataset\real\samples\R002\layout' --platform linux/amd64 --version-id 'L01:E080' --output '..\..\output\recovered.bin'

Linux/WSL2:

    ./target/release/oci-forensics-rust recover ../../dataset/dataset/real/samples/R002/layout --platform linux/amd64 --version-id L01:E080 --output ../../output/recovered.bin

Tool không ghi đè output đã tồn tại và xác minh SHA-256 trước khi hoàn tất.

## Benchmark

Kết quả tổng hợp 150 image nằm tại:

    dataset/dataset/real/reports/report.xlsx

Báo cáo hiện ghi nhận Rust đúng 150/150 image theo ground truth.

## Giới hạn

- Chỉ nhận OCI Image Layout cục bộ.
- Chưa có <code>--image</code>, <code>--ref</code>, <code>--help</code> và <code>--version</code>.
- Không ghi đè file recover đã tồn tại.
- Layer media type ngoài TAR, gzip và zstd có thể bị từ chối.
- Các hàm Rust hiện được tổ chức trong <code>src/main.rs</code>; binary CLI là
  interface tích hợp chính.

Tài liệu API: [docs/APIs.md](docs/APIs.md).
