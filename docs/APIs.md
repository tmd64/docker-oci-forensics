# API Documentation — OCI Forensics Rust

## 1. Package và build

Package được khai báo trong:

    src/rust_analyzer/Cargo.toml

Binary:

    oci-forensics-rust

Build:

    cd src/rust_analyzer
    cargo build --release

Chạy test:

    cargo test

Crate chính:

- <code>flate2</code>: giải nén gzip.
- <code>serde</code>, <code>serde_json</code>: mô hình và JSON.
- <code>sha2</code>: SHA-256.
- <code>tar</code>: đọc TAR layer.
- <code>thiserror</code>: error type.
- <code>zstd</code>: giải nén zstd.

## 2. CLI API

### 2.1 Analyze

    oci-forensics-rust analyze LAYOUT
      [--platform PLATFORM]
      [--json OUTPUT.json]
      [--csv OUTPUT.csv]
      [--quiet]

Tham số:

| Tham số | Bắt buộc | Mô tả |
|---|---:|---|
| <code>LAYOUT</code> | Có | Thư mục OCI Image Layout |
| <code>--platform</code> | Không | Platform dạng <code>os/architecture</code>; mặc định <code>linux/amd64</code> |
| <code>--json</code> | Không | Ghi báo cáo JSON |
| <code>--csv</code> | Không | Ghi residual findings dạng CSV |
| <code>--quiet</code> | Không | Không in terminal summary |

<code>LAYOUT</code> phải có:

    LAYOUT/
      oci-layout
      index.json
      blobs/sha256/<digest>

Bản Rust hiện tại chỉ nhận OCI Image Layout cục bộ. Việc chuyển registry,
Docker archive hoặc Docker Engine image sang OCI Layout phải thực hiện bằng
công cụ ngoài trước khi gọi binary.

### 2.2 Recover

    oci-forensics-rust recover LAYOUT
      --platform PLATFORM
      --version-id VERSION_ID
      --output OUTPUT

<code>VERSION_ID</code> được lấy từ <code>findings[].version_id</code> trong
JSON của lệnh <code>analyze</code>. Binary luôn từ chối ghi đè output đã tồn
tại; hiện không có tùy chọn <code>--overwrite</code>.

### 2.3 Ví dụ Windows

    Set-Location 'D:\Project 1\code\src\rust_analyzer'
    .\target\release\oci-forensics-rust.exe analyze '..\..\dataset\dataset\real\samples\R002\layout' --platform linux/amd64 --json '..\..\output\analysis.json' --csv '..\..\output\analysis.csv'

    .\target\release\oci-forensics-rust.exe recover '..\..\dataset\dataset\real\samples\R002\layout' --platform linux/amd64 --version-id 'L01:E080' --output '..\..\output\recovered.bin'

### 2.4 Ví dụ Linux/WSL2

    cd '/path/to/Project 1/code/src/rust_analyzer'
    ./target/release/oci-forensics-rust analyze ../../dataset/dataset/real/samples/R002/layout --platform linux/amd64 --json ../../output/analysis.json --csv ../../output/analysis.csv

    ./target/release/oci-forensics-rust recover ../../dataset/dataset/real/samples/R002/layout --platform linux/amd64 --version-id L01:E080 --output ../../output/recovered.bin

## 3. Terminal output

Khi chạy <code>analyze</code> không có <code>--quiet</code>, binary in:

    complete manifest=<digest> layers=<n> entries=<n> versions=<n> residuals=<n>

Mỗi residual finding tiếp theo:

    VERSION_ID RETIREMENT_REASON ORIGINAL_PATH CONTENT_SHA256

Binary hiện tại chưa có tùy chọn <code>--help</code> hoặc <code>--version</code>.
Khi thiếu tham số, tool in usage nội bộ và trả exit code 1.

## 4. JSON output contract

JSON do Rust sinh có schema:

    {
      "schema_version": 1,
      "status": "complete",
      "manifest_digest": "sha256:...",
      "platform": "linux/amd64",
      "layers": 15,
      "tar_entries": 13317,
      "tar_entries_by_layer": {},
      "regular_versions": 9900,
      "residual_count": 68,
      "findings": [],
      "final_filesystem": {},
      "warnings": []
    }

Các trường:

- <code>schema_version</code>: phiên bản schema.
- <code>status</code>: trạng thái phân tích.
- <code>manifest_digest</code>: manifest được chọn.
- <code>platform</code>: platform của manifest.
- <code>layers</code>: số filesystem layer.
- <code>tar_entries</code>: số TAR entry.
- <code>tar_entries_by_layer</code>: số entry theo layer index.
- <code>regular_versions</code>: số regular-file payload trong lịch sử.
- <code>residual_count</code>: số phiên bản không còn hiện hành.
- <code>findings</code>: danh sách residual finding.
- <code>final_filesystem</code>: filesystem sau layer cuối.
- <code>warnings</code>: cảnh báo.

Một phần tử <code>findings</code> có dạng:

    {
      "version_id": "L01:E080",
      "original_path": "etc/example.conf",
      "layer_index": 0,
      "tar_entry_index": 79,
      "source_blob_digest": "sha256:...",
      "content_sha256": "sha256:...",
      "size": 4095,
      "retirement_reason": "OVERWRITTEN",
      "cause_layer": 1,
      "cause_path": "etc/example.conf",
      "final_path_status": "regular",
      "same_content_visible": false
    }

<code>version_id</code> hiển thị layer và TAR entry bắt đầu từ 1, ví dụ
<code>L01:E080</code>. Các trường <code>layer_index</code> và
<code>tar_entry_index</code> là chỉ số nội bộ bắt đầu từ 0.

## 5. CSV output contract

CSV do Rust sinh có các cột:

    version_id,original_path,layer_index,tar_entry_index,content_sha256,size,retirement_reason

CSV chỉ chứa residual findings. Thông tin filesystem cuối và thống kê layer
được lấy từ JSON.

## 6. Error contract

| Tình huống | Output | Exit code |
|---|---|---:|
| Thành công | JSON/CSV hoặc terminal summary | 0 |
| Thiếu command/tham số | <code>Error: ...</code> trên stderr | 1 |
| Input không hợp lệ | <code>Error: ...</code> trên stderr | 1 |
| Blob/layer sai digest hoặc size | <code>Error: ...</code> trên stderr | 1 |
| Platform không có manifest | <code>Error: ...</code> trên stderr | 1 |
| TAR path không an toàn | <code>Error: ...</code> trên stderr | 1 |
| Version không tồn tại | <code>Error: ...</code> trên stderr | 1 |
| Output recover đã tồn tại | <code>Error: ...</code> trên stderr | 1 |

## 7. Internal Rust API

Các hàm dưới đây là pipeline nội bộ trong <code>src/main.rs</code>; chúng được
ghi lại để mô tả code convention và luồng xử lý, không phải API library công
khai.

| Hàm | Input | Output | Trách nhiệm |
|---|---|---|---|
| <code>load_image</code> | Layout, platform | <code>ImageData</code> | Đọc index, manifest, config và layer metadata |
| <code>select_manifest</code> | Layout, descriptor, platform | Manifest digest/platform | Chọn manifest theo platform |
| <code>read_blob</code> | Layout, digest | Bytes | Đọc blob và kiểm SHA-256/size |
| <code>parse_layer</code> | Layout, <code>LayerMeta</code> | <code>Vec&lt;ParsedEntry&gt;</code> | Decode layer, đọc TAR, hash regular file |
| <code>reconstruct</code> | Parsed entries | State, versions, events | Tái dựng filesystem và xử lý whiteout |
| <code>analysis</code> | <code>ImageData</code> | JSON value | Tạo findings và final filesystem |
| <code>write_json</code> | Path, JSON value | <code>AppResult&lt;()&gt;</code> | Ghi JSON report |
| <code>write_csv</code> | Path, JSON value | <code>AppResult&lt;()&gt;</code> | Ghi residual CSV |
| <code>recover</code> | Image, version ID, output | JSON value | Khôi phục TAR entry và kiểm SHA-256 |
| <code>run</code> | CLI arguments | <code>AppResult&lt;()&gt;</code> | Dispatch <code>analyze</code>/<code>recover</code> |

## 8. Data model

- <code>LayerMeta</code>: digest, media type, size và DiffID của layer.
- <code>ParsedEntry</code>: path, type, layer index, TAR entry index, link và hash.
- <code>Node</code>: trạng thái hiện hành của một filesystem path.
- <code>Version</code>: provenance của regular-file payload.
- <code>Event</code>: nguyên nhân version bị loại khỏi trạng thái hiện hành.
- <code>Finding</code>: residual result được xuất ra JSON.
- <code>ImageData</code>: layout, manifest, platform, layers và parsed entries.
- <code>StateIndex</code>: Hash Map node kết hợp chỉ mục children dạng Path Tree.
