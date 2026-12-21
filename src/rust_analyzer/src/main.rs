use flate2::read::GzDecoder;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use tar::Archive;
use thiserror::Error;

#[derive(Debug, Error)]
enum AppError {
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

type AppResult<T> = Result<T, AppError>;

#[derive(Clone, Debug)]
struct LayerMeta {
    index: usize,
    digest: String,
    media_type: String,
    size: u64,
    diff_id: Option<String>,
}

#[derive(Clone, Debug)]
struct ParsedEntry {
    layer_index: usize,
    entry_index: usize,
    path: String,
    entry_type: String,
    size: u64,
    link_target: Option<String>,
    content_sha256: Option<String>,
    blob_digest: String,
    tar_entry_type: String,
    mode: Option<u64>,
    uid: Option<u64>,
    gid: Option<u64>,
    mtime: Option<f64>,
    dev_major: Option<u64>,
    dev_minor: Option<u64>,
}

#[derive(Clone, Debug)]
struct Node {
    entry_type: String,
    layer_index: usize,
    active_version_id: Option<String>,
    size: Option<u64>,
    content_sha256: Option<String>,
    link_target: Option<String>,
    content_version_id: Option<String>,
    tar_entry_type: String,
    owns_payload: bool,
    mode: Option<u64>,
    uid: Option<u64>,
    gid: Option<u64>,
    mtime: Option<f64>,
    dev_major: Option<u64>,
    dev_minor: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
struct Version {
    version_id: String,
    original_path: String,
    layer_index: usize,
    entry_index: usize,
    source_blob_digest: String,
    size: u64,
    content_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
struct Event {
    version_id: String,
    reason: String,
    cause_layer: usize,
    cause_path: String,
}

#[derive(Clone, Debug, Serialize)]
struct Finding {
    version_id: String,
    original_path: String,
    layer_index: usize,
    tar_entry_index: usize,
    source_blob_digest: String,
    content_sha256: String,
    size: u64,
    retirement_reason: String,
    cause_layer: usize,
    cause_path: String,
    final_path_status: String,
    same_content_visible: bool,
}

#[derive(Clone, Debug)]
struct ImageData {
    layout: PathBuf,
    manifest_digest: String,
    platform: String,
    layers: Vec<LayerMeta>,
    entries: Vec<ParsedEntry>,
}

#[derive(Default)]
struct StateIndex {
    nodes: HashMap<String, Node>,
    children: HashMap<String, BTreeSet<String>>,
}

impl StateIndex {
    fn get(&self, path: &str) -> Option<&Node> {
        self.nodes.get(path)
    }

    fn values(&self) -> impl Iterator<Item = &Node> {
        self.nodes.values()
    }

    fn iter(&self) -> impl Iterator<Item = (&String, &Node)> {
        self.nodes.iter()
    }

    fn insert(&mut self, path: String, node: Node) {
        if self.nodes.contains_key(&path) {
            self.unlink(&path);
        }
        let p = parent(&path);
        self.children.entry(p).or_default().insert(path.clone());
        self.children.entry(path.clone()).or_default();
        self.nodes.insert(path, node);
    }

    fn unlink(&mut self, path: &str) {
        let p = parent(path);
        if let Some(children) = self.children.get_mut(&p) {
            children.remove(path);
        }
    }

    fn remove(&mut self, path: &str) -> Option<Node> {
        self.unlink(path);
        self.children.remove(path);
        self.nodes.remove(path)
    }

    fn descendants(&self, path: &str, include_self: bool) -> Vec<String> {
        let mut out = Vec::new();
        if include_self && self.nodes.contains_key(path) {
            out.push(path.to_string());
        }
        let mut stack: Vec<String> = self
            .children
            .get(path)
            .into_iter()
            .flat_map(|children| children.iter().cloned())
            .collect();
        while let Some(current) = stack.pop() {
            out.push(current.clone());
            if let Some(children) = self.children.get(&current) {
                stack.extend(children.iter().cloned());
            }
        }
        out.sort_by_key(|value| std::cmp::Reverse(value.matches('/').count()));
        out
    }
}

fn hash_reader<R: Read>(mut reader: R) -> AppResult<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        size += n as u64;
    }
    Ok((format!("sha256:{:x}", hasher.finalize()), size))
}

struct DigestReader<R> {
    inner: R,
    hasher: Sha256,
    size: u64,
}

impl<R> DigestReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            size: 0,
        }
    }

    fn finish(self) -> (String, u64) {
        (format!("sha256:{:x}", self.hasher.finalize()), self.size)
    }
}

impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buffer)?;
        if n > 0 {
            self.hasher.update(&buffer[..n]);
            self.size += n as u64;
        }
        Ok(n)
    }
}

fn sha256_reader<R: Read>(reader: R) -> AppResult<(String, u64)> {
    hash_reader(reader)
}

fn blob_path(layout: &Path, digest: &str) -> AppResult<PathBuf> {
    let (algorithm, value) = digest
        .split_once(':')
        .ok_or_else(|| AppError::Message(format!("invalid digest {digest}")))?;
    Ok(layout.join("blobs").join(algorithm).join(value))
}

fn read_blob(layout: &Path, digest: &str) -> AppResult<Vec<u8>> {
    let path = blob_path(layout, digest)?;
    let (actual, size) = sha256_reader(File::open(&path)?)?;
    if actual != digest {
        return Err(AppError::Message(format!(
            "blob digest mismatch: expected {digest}, got {actual}"
        )));
    }
    let bytes = fs::read(&path)?;
    if bytes.len() as u64 != size {
        return Err(AppError::Message(format!(
            "blob size changed while reading {digest}"
        )));
    }
    Ok(bytes)
}

fn safe_path(path: &str) -> AppResult<()> {
    let p = Path::new(path);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(AppError::Message(format!("unsafe_tar_path: {path}")));
    }
    Ok(())
}

fn normalize_tar_path(raw: &str) -> String {
    // Match Python safe_tar_path: remove empty and "." components, including
    // the trailing slash used by TAR directory headers, but preserve ".." so
    // safe_path can reject traversal instead of silently normalizing it.
    raw.split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn parent(path: &str) -> String {
    path.rsplit_once('/')
        .map(|(p, _)| p.to_string())
        .unwrap_or_default()
}
fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn open_layer(path: &Path, media_type: &str) -> AppResult<Box<dyn Read>> {
    let file = File::open(path)?;
    let lower = media_type.to_ascii_lowercase();
    if lower.contains("zstd") {
        Ok(Box::new(zstd::stream::read::Decoder::new(file)?))
    } else if lower.contains("gzip") || lower.contains("tar+gzip") {
        Ok(Box::new(GzDecoder::new(file)))
    } else if lower.contains("tar") {
        Ok(Box::new(file))
    } else {
        Err(AppError::Message(format!(
            "unsupported_layer_media_type: {media_type}"
        )))
    }
}

fn tar_entry_type<R: Read>(entry: &tar::Entry<'_, R>) -> &'static str {
    let kind = entry.header().entry_type();
    if kind.is_file() {
        "regular"
    } else if kind.is_dir() {
        "dir"
    } else if kind.is_symlink() {
        "symlink"
    } else if kind.is_hard_link() {
        "hardlink"
    } else if kind.is_fifo() {
        "fifo"
    } else if kind.is_character_special() {
        "char"
    } else if kind.is_block_special() {
        "block"
    } else {
        "unsupported"
    }
}

fn parse_layer(layout: &Path, layer: &LayerMeta) -> AppResult<Vec<ParsedEntry>> {
    let path = blob_path(layout, &layer.digest)?;
    let (compressed_digest, compressed) = hash_reader(File::open(&path)?)?;
    if compressed_digest != layer.digest {
        return Err(AppError::Message(format!(
            "layer digest mismatch: expected {}, got {}",
            layer.digest, compressed_digest
        )));
    }
    if compressed != layer.size {
        return Err(AppError::Message(format!(
            "layer size mismatch {}: {} != {}",
            layer.digest, compressed, layer.size
        )));
    }
    let reader = DigestReader::new(open_layer(&path, &layer.media_type)?);
    let mut archive = Archive::new(reader);
    let mut output = Vec::new();
    for (entry_index, result) in archive.entries()?.enumerate() {
        let mut entry = result?;
        let raw_path = normalize_tar_path(&entry.path()?.to_string_lossy());
        safe_path(&raw_path)?;
        let kind = tar_entry_type(&entry).to_string();
        // Python's reader treats a legal TAR root-directory header (`./`) as
        // archive metadata rather than a FinalFS entry, while preserving the
        // original TAR entry index for later provenance.
        if raw_path.is_empty() {
            continue;
        }
        let size = entry.header().size().unwrap_or(0);
        let link_target = entry.link_name()?.map(|p| p.to_string_lossy().to_string());
        let mode = entry.header().mode().ok().map(|v| v as u64);
        let uid = entry.header().uid().ok();
        let gid = entry.header().gid().ok();
        let pax_mtime = {
            let mut value = None;
            if let Some(extensions) = entry.pax_extensions()? {
                for extension in extensions {
                    let extension = extension?;
                    if extension.key() == Ok("mtime") {
                        value = extension
                            .value()
                            .ok()
                            .and_then(|raw| raw.parse::<f64>().ok());
                    }
                }
            }
            value
        };
        let mtime = pax_mtime.or_else(|| entry.header().mtime().ok().map(|v| v as f64));
        let dev_major = entry
            .header()
            .device_major()
            .ok()
            .flatten()
            .map(|v| v as u64);
        let dev_minor = entry
            .header()
            .device_minor()
            .ok()
            .flatten()
            .map(|v| v as u64);
        let content_sha256 = if kind == "regular" {
            let (digest, actual_size) = sha256_reader(&mut entry)?;
            if actual_size != size {
                return Err(AppError::Message(format!("tar size mismatch {raw_path}")));
            }
            Some(digest)
        } else {
            None
        };
        output.push(ParsedEntry {
            layer_index: layer.index,
            entry_index,
            path: raw_path,
            entry_type: kind.clone(),
            size,
            link_target,
            content_sha256,
            blob_digest: layer.digest.clone(),
            tar_entry_type: kind,
            mode,
            uid,
            gid,
            mtime,
            dev_major,
            dev_minor,
        });
    }
    let mut digest_reader = archive.into_inner();
    io::copy(&mut digest_reader, &mut io::sink())?;
    let (diff_id, _) = digest_reader.finish();
    if let Some(expected) = &layer.diff_id {
        if &diff_id != expected {
            return Err(AppError::Message(format!(
                "layer diff_id mismatch: expected {expected}, got {diff_id}"
            )));
        }
    }
    Ok(output)
}

fn descriptor_platform(descriptor: &Value) -> Option<String> {
    descriptor.get("platform").and_then(|p| {
        let os = p.get("os")?.as_str()?;
        let arch = p.get("architecture")?.as_str()?;
        Some(format!("{os}/{arch}"))
    })
}

fn matches_platform(descriptor: &Value, platform: &str) -> bool {
    descriptor_platform(descriptor).as_deref() == Some(platform)
}

fn select_manifest(
    layout: &Path,
    descriptor: &Value,
    requested_platform: &str,
) -> AppResult<(String, String)> {
    let digest = descriptor
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::Message("manifest descriptor missing digest".into()))?;
    let media = descriptor
        .get("mediaType")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let bytes = read_blob(layout, digest)?;
    let document: Value = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::Message(format!("invalid manifest or index blob: {digest}")))?;
    if document.get("config").is_some() && document.get("layers").is_some() {
        return Ok((
            digest.to_string(),
            descriptor_platform(descriptor).unwrap_or_else(|| requested_platform.to_string()),
        ));
    }
    let children = document
        .get("manifests")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AppError::Message(format!("unsupported OCI descriptor media type: {media}"))
        })?;
    let candidates: Vec<&Value> = children
        .iter()
        .filter(|child| matches_platform(child, requested_platform))
        .collect();
    if candidates.len() == 1 {
        return select_manifest(layout, candidates[0], requested_platform);
    }
    if candidates.is_empty() && children.len() == 1 {
        return select_manifest(layout, &children[0], requested_platform);
    }
    Err(AppError::Message(format!(
        "no unique nested manifest for platform {requested_platform}"
    )))
}

fn load_image(layout: &Path, platform: &str) -> AppResult<ImageData> {
    let index: Value = serde_json::from_slice(&fs::read(layout.join("index.json"))?)?;
    let descriptors = index
        .get("manifests")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::Message("index missing manifests".into()))?;
    let selected = descriptors
        .iter()
        .find(|d| matches_platform(d, platform))
        .or_else(|| {
            if descriptors.len() == 1 {
                descriptors.first()
            } else {
                None
            }
        })
        .ok_or_else(|| AppError::Message(format!("no manifest for platform {platform}")))?;
    let (manifest_digest, selected_platform) = select_manifest(layout, selected, platform)?;
    let manifest_bytes = read_blob(layout, &manifest_digest)?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)?;
    let config_digest = manifest
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::Message("manifest missing config digest".into()))?;
    let config: Value = serde_json::from_slice(&read_blob(layout, config_digest)?)?;
    let diff_ids = config
        .get("rootfs")
        .and_then(|rootfs| rootfs.get("diff_ids"))
        .and_then(Value::as_array);
    let mut layers = Vec::new();
    for (index, descriptor) in manifest
        .get("layers")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::Message("manifest missing layers".into()))?
        .iter()
        .enumerate()
    {
        layers.push(LayerMeta {
            index,
            digest: descriptor
                .get("digest")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::Message("layer missing digest".into()))?
                .to_string(),
            media_type: descriptor
                .get("mediaType")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            size: descriptor.get("size").and_then(Value::as_u64).unwrap_or(0),
            diff_id: diff_ids
                .and_then(|ids| ids.get(index))
                .and_then(Value::as_str)
                .map(str::to_string),
        });
    }
    let mut entries = Vec::new();
    for layer in &layers {
        entries.extend(parse_layer(layout, layer)?);
    }
    Ok(ImageData {
        layout: layout.to_path_buf(),
        manifest_digest,
        platform: selected_platform,
        layers,
        entries,
    })
}

fn retire(
    node: &Node,
    reason: &str,
    layer: usize,
    cause: &str,
    events: &mut HashMap<String, Event>,
) {
    if node.owns_payload {
        if let Some(id) = &node.active_version_id {
            events.insert(
                id.clone(),
                Event {
                    version_id: id.clone(),
                    reason: reason.to_string(),
                    cause_layer: layer,
                    cause_path: cause.to_string(),
                },
            );
        }
    }
}

fn ensure_parents(state: &mut StateIndex, path: &str, layer: usize) -> AppResult<()> {
    let parts: Vec<&str> = path.split('/').collect();
    let mut current = String::new();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        current = if current.is_empty() {
            (*part).to_string()
        } else {
            format!("{current}/{part}")
        };
        if let Some(node) = state.get(&current) {
            if node.entry_type != "dir" {
                return Err(AppError::Message(format!(
                    "non-directory ancestor for {path}: {current}"
                )));
            }
        } else {
            state.insert(
                current.clone(),
                Node {
                    entry_type: "dir".into(),
                    layer_index: layer,
                    active_version_id: None,
                    size: None,
                    content_sha256: None,
                    link_target: None,
                    content_version_id: None,
                    tar_entry_type: "metadata".into(),
                    owns_payload: false,
                    mode: None,
                    uid: None,
                    gid: None,
                    mtime: None,
                    dev_major: None,
                    dev_minor: None,
                },
            );
        }
    }
    Ok(())
}

fn marker(entry: &ParsedEntry) -> Option<&'static str> {
    if entry.entry_type != "regular" {
        return None;
    }
    match base(&entry.path) {
        ".wh..wh..opq" => Some("opaque"),
        name if name.starts_with(".wh.") => Some("whiteout"),
        _ => None,
    }
}

fn reconstruct(
    entries: &[ParsedEntry],
) -> AppResult<(StateIndex, Vec<Version>, HashMap<String, Event>)> {
    let mut state = StateIndex::default();
    let mut versions = Vec::new();
    let mut events = HashMap::new();
    let mut grouped: BTreeMap<usize, Vec<&ParsedEntry>> = BTreeMap::new();
    for entry in entries {
        grouped.entry(entry.layer_index).or_default().push(entry);
    }
    for (layer, layer_entries) in grouped {
        for entry in &layer_entries {
            if let Some(kind) = marker(entry) {
                let p = parent(&entry.path);
                if kind == "opaque" {
                    for victim in state.descendants(&p, false) {
                        if let Some(node) = state.remove(&victim) {
                            retire(&node, "OPAQUE_HIDDEN", layer, &p, &mut events);
                        }
                    }
                } else {
                    let target_name = base(&entry.path).strip_prefix(".wh.").unwrap_or("");
                    let target = if p.is_empty() {
                        target_name.to_string()
                    } else {
                        format!("{p}/{target_name}")
                    };
                    for victim in state.descendants(&target, true) {
                        if let Some(node) = state.remove(&victim) {
                            retire(&node, "DELETED", layer, &target, &mut events);
                        }
                    }
                }
            }
        }
        for entry in layer_entries {
            if marker(entry).is_some() {
                continue;
            }
            ensure_parents(&mut state, &entry.path, layer)?;
            let existing_type = state.get(&entry.path).map(|n| n.entry_type.clone());
            let victims = if entry.entry_type == "dir" && existing_type.as_deref() == Some("dir") {
                Vec::new()
            } else {
                state.descendants(&entry.path, true)
            };
            for victim in victims {
                if let Some(node) = state.remove(&victim) {
                    retire(
                        &node,
                        if victim == entry.path {
                            "OVERWRITTEN"
                        } else {
                            "ANCESTOR_REPLACED"
                        },
                        layer,
                        &entry.path,
                        &mut events,
                    );
                }
            }
            let node = if entry.entry_type == "regular" {
                let version_id = format!("L{:02}:E{:03}", layer + 1, entry.entry_index + 1);
                versions.push(Version {
                    version_id: version_id.clone(),
                    original_path: entry.path.clone(),
                    layer_index: layer,
                    entry_index: entry.entry_index,
                    source_blob_digest: entry.blob_digest.clone(),
                    size: entry.size,
                    content_sha256: entry.content_sha256.clone().unwrap_or_default(),
                });
                Node {
                    entry_type: "regular".into(),
                    layer_index: layer,
                    active_version_id: Some(version_id.clone()),
                    size: Some(entry.size),
                    content_sha256: entry.content_sha256.clone(),
                    link_target: None,
                    content_version_id: Some(version_id),
                    tar_entry_type: entry.tar_entry_type.clone(),
                    owns_payload: true,
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    mtime: entry.mtime,
                    dev_major: None,
                    dev_minor: None,
                }
            } else if entry.entry_type == "hardlink" {
                let target_path = entry.link_target.clone().unwrap_or_default();
                let target = state.get(&target_path).cloned().ok_or_else(|| {
                    AppError::Message(format!(
                        "hardlink target not current file payload: {}",
                        entry.path
                    ))
                })?;
                if target.entry_type != "regular" || target.content_version_id.is_none() {
                    return Err(AppError::Message(format!(
                        "hardlink target not current file payload: {}",
                        entry.path
                    )));
                }
                Node {
                    entry_type: "regular".into(),
                    layer_index: layer,
                    active_version_id: None,
                    size: target.size,
                    content_sha256: target.content_sha256,
                    link_target: entry.link_target.clone(),
                    content_version_id: target.content_version_id,
                    tar_entry_type: "hardlink".into(),
                    owns_payload: false,
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    mtime: entry.mtime,
                    dev_major: None,
                    dev_minor: None,
                }
            } else {
                Node {
                    entry_type: entry.entry_type.clone(),
                    layer_index: layer,
                    active_version_id: None,
                    size: None,
                    content_sha256: None,
                    link_target: entry.link_target.clone(),
                    content_version_id: None,
                    tar_entry_type: entry.tar_entry_type.clone(),
                    owns_payload: false,
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    mtime: entry.mtime,
                    dev_major: entry.dev_major,
                    dev_minor: entry.dev_minor,
                }
            };
            state.insert(entry.path.clone(), node);
        }
    }
    Ok((state, versions, events))
}

fn node_json(node: &Node) -> Value {
    json!({"entry_type":node.entry_type,"layer_index":node.layer_index,"active_version_id":node.active_version_id,"size":node.size,"content_sha256":node.content_sha256,"link_target":node.link_target,"content_version_id":node.content_version_id,"tar_entry_type":node.tar_entry_type,"mode":node.mode,"uid":node.uid,"gid":node.gid,"mtime":node.mtime,"dev_major":node.dev_major,"dev_minor":node.dev_minor})
}

fn analysis(image: &ImageData) -> AppResult<Value> {
    let (state, versions, events) = reconstruct(&image.entries)?;
    let visible: HashSet<String> = state
        .values()
        .filter_map(|n| {
            if n.entry_type == "regular" {
                n.content_sha256.clone()
            } else {
                None
            }
        })
        .collect();
    let mut findings = Vec::new();
    for version in &versions {
        if state
            .get(&version.original_path)
            .and_then(|n| n.active_version_id.as_ref())
            == Some(&version.version_id)
        {
            continue;
        }
        let Some(event) = events.get(&version.version_id) else {
            continue;
        };
        let status = state
            .get(&version.original_path)
            .map(|n| n.entry_type.clone())
            .unwrap_or_else(|| "absent".into());
        findings.push(Finding {
            version_id: version.version_id.clone(),
            original_path: version.original_path.clone(),
            layer_index: version.layer_index,
            tar_entry_index: version.entry_index,
            source_blob_digest: version.source_blob_digest.clone(),
            content_sha256: version.content_sha256.clone(),
            size: version.size,
            retirement_reason: event.reason.clone(),
            cause_layer: event.cause_layer,
            cause_path: event.cause_path.clone(),
            final_path_status: status,
            same_content_visible: visible.contains(&version.content_sha256),
        });
    }
    let final_filesystem: BTreeMap<String, Value> = state
        .iter()
        .map(|(path, node)| (path.clone(), node_json(node)))
        .collect();
    let mut entries_by_layer: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &image.entries {
        *entries_by_layer
            .entry(entry.layer_index.to_string())
            .or_default() += 1;
    }
    Ok(
        json!({"schema_version":1,"status":"complete","manifest_digest":image.manifest_digest,"platform":image.platform,"layers":image.layers.len(),"tar_entries":image.entries.len(),"tar_entries_by_layer":entries_by_layer,"regular_versions":versions.len(),"residual_count":findings.len(),"findings":findings,"final_filesystem":final_filesystem,"warnings":[]}),
    )
}

fn terminal_report(result: &Value) -> String {
    let text = |name: &str| result.get(name).and_then(Value::as_str).unwrap_or("");
    let number = |name: &str| result.get(name).map(Value::to_string).unwrap_or_default();
    let mut lines = vec![format!(
        "{} manifest={} layers={} entries={} versions={} residuals={}",
        text("status"),
        text("manifest_digest"),
        number("layers"),
        number("tar_entries"),
        number("regular_versions"),
        number("residual_count")
    )];
    if let Some(findings) = result.get("findings").and_then(Value::as_array) {
        for finding in findings {
            lines.push(format!(
                "{} {} {} {}",
                finding
                    .get("version_id")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                finding
                    .get("retirement_reason")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                finding
                    .get("original_path")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                finding
                    .get("content_sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ));
        }
    }
    lines.join("\n")
}

fn ensure_output_parent(path: &Path) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

fn write_json(path: &Path, result: &Value) -> AppResult<()> {
    ensure_output_parent(path)?;
    fs::write(path, serde_json::to_vec_pretty(result)?)?;
    Ok(())
}

fn write_csv(path: &Path, result: &Value) -> AppResult<()> {
    ensure_output_parent(path)?;
    let mut file = File::create(path)?;
    writeln!(file, "version_id,original_path,layer_index,tar_entry_index,content_sha256,size,retirement_reason")?;
    if let Some(findings) = result.get("findings").and_then(Value::as_array) {
        for finding in findings {
            writeln!(
                file,
                "{},{},{},{},{},{},{}",
                finding["version_id"],
                finding["original_path"],
                finding["layer_index"],
                finding["tar_entry_index"],
                finding["content_sha256"],
                finding["size"],
                finding["retirement_reason"]
            )?;
        }
    }
    Ok(())
}

fn recover(image: &ImageData, version_id: &str, output: &Path) -> AppResult<Value> {
    let version = image
        .entries
        .iter()
        .find(|entry| {
            entry.entry_type == "regular"
                && format!(
                    "L{:02}:E{:03}",
                    entry.layer_index + 1,
                    entry.entry_index + 1
                ) == version_id
        })
        .ok_or_else(|| AppError::Message(format!("version not found: {version_id}")))?;
    let layer = image
        .layers
        .iter()
        .find(|layer| layer.index == version.layer_index)
        .ok_or_else(|| AppError::Message("layer not found".into()))?;
    let path = blob_path(&image.layout, &layer.digest)?;
    let reader = open_layer(&path, &layer.media_type)?;
    let mut archive = Archive::new(reader);
    for (index, result) in archive.entries()?.enumerate() {
        let mut entry = result?;
        if index != version.entry_index {
            continue;
        }
        if let Some(parent) = output.parent() {
            fs::create_dir_all(parent)?;
        }
        if output.exists() {
            return Err(AppError::Message(format!(
                "refusing to overwrite existing recovery output: {}",
                output.display()
            )));
        }
        let file_name = output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("recovered");
        let temporary = output.with_file_name(format!(".{file_name}.part-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let mut buffer = [0u8; 1024 * 1024];
        loop {
            let n = entry.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            file.write_all(&buffer[..n])?;
            hasher.update(&buffer[..n]);
            size += n as u64;
        }
        file.flush()?;
        let digest = format!("sha256:{:x}", hasher.finalize());
        if Some(digest.clone()) != version.content_sha256 {
            let _ = fs::remove_file(&temporary);
            return Err(AppError::Message(format!(
                "recovered hash mismatch: {digest} != {:?}",
                version.content_sha256
            )));
        }
        drop(file);
        if output.exists() {
            let _ = fs::remove_file(&temporary);
            return Err(AppError::Message(format!(
                "refusing to overwrite existing recovery output: {}",
                output.display()
            )));
        }
        fs::rename(&temporary, output)?;
        return Ok(
            json!({"version_id":version_id,"original_path":version.path,"size":size,"content_sha256":digest,"output":output}),
        );
    }
    Err(AppError::Message("tar entry not found".into()))
}

fn run() -> AppResult<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: oci-forensics-rust analyze LAYOUT [--platform linux/amd64] [--json OUT] [--csv OUT] | recover LAYOUT --version-id ID --output OUT");
        return Err(AppError::Message("missing command".into()));
    }
    let command = &args[1];
    let layout = PathBuf::from(&args[2]);
    let platform = args
        .iter()
        .position(|x| x == "--platform")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| "linux/amd64".into());
    let image = load_image(&layout, &platform)?;
    if command == "analyze" {
        let result = analysis(&image)?;
        let quiet = args.iter().any(|arg| arg == "--quiet");
        if let Some(i) = args.iter().position(|x| x == "--json") {
            if let Some(path) = args.get(i + 1) {
                write_json(Path::new(path), &result)?;
            }
        }
        if let Some(i) = args.iter().position(|x| x == "--csv") {
            if let Some(path) = args.get(i + 1) {
                write_csv(Path::new(path), &result)?;
            }
        }
        if !quiet {
            println!("{}", terminal_report(&result));
        }
        Ok(())
    } else if command == "recover" {
        let id = args
            .iter()
            .position(|x| x == "--version-id")
            .and_then(|i| args.get(i + 1))
            .ok_or_else(|| AppError::Message("missing --version-id".into()))?;
        let output = args
            .iter()
            .position(|x| x == "--output")
            .and_then(|i| args.get(i + 1))
            .ok_or_else(|| AppError::Message("missing --output".into()))?;
        println!(
            "{}",
            serde_json::to_string(&recover(&image, id, Path::new(output))?)?
        );
        Ok(())
    } else {
        Err(AppError::Message(format!("unknown command {command}")))
    }
}

fn main() {
    // Windows gives the process a smaller default stack than the WSL/Linux
    // environment used during development. Large OCI images can otherwise
    // overflow the stack while tar entries are decoded and indexed.
    let worker = std::thread::Builder::new()
        .name("oci-forensics-rust".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(run)
        .expect("cannot start analyzer worker thread");
    match worker.join() {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            eprintln!("Error: {error}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("Error: analyzer worker thread panicked");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{hash_reader, normalize_tar_path, Node, StateIndex};
    use std::io::Cursor;

    fn dir_node() -> Node {
        Node {
            entry_type: "dir".into(),
            layer_index: 0,
            active_version_id: None,
            size: None,
            content_sha256: None,
            link_target: None,
            content_version_id: None,
            tar_entry_type: "metadata".into(),
            owns_payload: false,
            mode: None,
            uid: None,
            gid: None,
            mtime: None,
            dev_major: None,
            dev_minor: None,
        }
    }

    #[test]
    fn normalizes_leading_dot_segments() {
        assert_eq!(
            normalize_tar_path("./usr/lib/os-release"),
            "usr/lib/os-release"
        );
        assert_eq!(normalize_tar_path("././etc/passwd"), "etc/passwd");
        assert_eq!(normalize_tar_path("./"), "");
        assert_eq!(normalize_tar_path("etc/passwd"), "etc/passwd");
    }

    #[test]
    fn normalizes_tar_directory_slashes() {
        assert_eq!(normalize_tar_path("./boot/"), "boot");
        assert_eq!(normalize_tar_path("etc//ssl/"), "etc/ssl");
        assert_eq!(normalize_tar_path("a/../b/"), "a/../b");
        assert_eq!(
            normalize_tar_path(r"usr/lib/name\x2dfile"),
            r"usr/lib/name\x2dfile"
        );
    }

    #[test]
    fn path_index_returns_only_subtree_and_removes_it() {
        let mut state = StateIndex::default();
        state.insert("etc".into(), dir_node());
        state.insert("etc/a".into(), dir_node());
        state.insert("etc/a/file".into(), dir_node());
        state.insert("usr/file".into(), dir_node());

        let descendants = state.descendants("etc", false);
        assert_eq!(descendants, vec!["etc/a/file", "etc/a"]);
        for path in descendants {
            state.remove(&path);
        }
        assert!(state.get("etc").is_some());
        assert!(state.get("etc/a").is_none());
        assert!(state.get("etc/a/file").is_none());
        assert!(state.get("usr/file").is_some());
    }

    #[test]
    fn streaming_hash_reports_digest_and_size_without_payload() {
        let (digest, size) = hash_reader(Cursor::new(b"abc".to_vec())).unwrap();
        assert_eq!(size, 3);
        assert_eq!(
            digest,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn path_index_handles_large_wide_tree_without_global_scan() {
        let mut state = StateIndex::default();
        for index in 0..100_000 {
            state.insert(format!("var/data/{index}/payload"), dir_node());
        }
        let descendants = state.descendants("var/data/99999", false);
        assert_eq!(descendants, vec!["var/data/99999/payload"]);
        assert!(state.descendants("etc", false).is_empty());
    }
}
