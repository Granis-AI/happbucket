//! Coordinator zome for hAppBucket (`0.7.1` / `hdk 0.7.1`).
//!
//! Stores compact private `BucketMeta`, `ObjectManifest`, `GrantRevocation`, and optional
//! Mode A `<= 1 MiB` `ObjectPart` entries on the agent's own source chain.

use happbucket_integrity::*;
use hdk::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CreateBucketInput {
    pub bucket: String,
    pub created_at_ms: u64,
    #[serde(default = "default_versioning")]
    pub versioning: String,
    #[serde(default)]
    pub default_retention_days: Option<u32>,
}

fn default_versioning() -> String {
    "Disabled".to_string()
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BucketView {
    pub bucket: String,
    pub created_at_ms: u64,
    pub versioning: String,
    pub default_retention_days: Option<u32>,
    pub action: ActionHash,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PutManifestInput {
    pub bucket: String,
    pub key: String,
    pub version_id: String,
    pub etag: String,
    pub size_bytes: u64,
    pub plaintext_sha256: String,
    pub blake3_root: String,
    pub content_type: String,
    pub blob_ref: String,
    pub chunk_size_bytes: u32,
    pub wrapped_dek: String,
    pub created_at_ms: u64,
    #[serde(default = "default_true")]
    pub replace_existing: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ManifestView {
    pub bucket: String,
    pub key: String,
    pub version_id: String,
    pub etag: String,
    pub size_bytes: u64,
    pub plaintext_sha256: String,
    pub blake3_root: String,
    pub content_type: String,
    pub blob_ref: String,
    pub chunk_size_bytes: u32,
    pub wrapped_dek: String,
    pub created_at_ms: u64,
    pub anchor: String,
    pub action: ActionHash,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GetManifestInput {
    pub bucket: String,
    pub key: String,
    #[serde(default)]
    pub version_id: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ListManifestsInput {
    pub bucket: String,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub delimiter: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ListManifestsOutput {
    pub bucket: String,
    pub prefix: String,
    pub delimiter: Option<String>,
    pub manifests: Vec<ManifestView>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    pub next_cursor: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RetireManifestInput {
    pub bucket: String,
    pub key: String,
    #[serde(default)]
    pub version_id: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct BucketUsage {
    pub bucket: String,
    pub live_objects: u64,
    pub live_bytes: u64,
    pub retired_objects: u64,
    pub parts_count: u64,
    pub part_bytes: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PutPartInput {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub part_number: u32,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub sha256: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PartView {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub part_number: u32,
    pub size_bytes: u64,
    pub sha256: String,
    pub entry_hash: EntryHash,
    pub action: ActionHash,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GetPartInput {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub part_number: u32,
    #[serde(default)]
    pub entry_hash: Option<EntryHash>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RevokeGrantInput {
    pub grant_tag: String,
    pub key_id: String,
    pub revoked_at_ms: u64,
    #[serde(default)]
    pub reason: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GrantRevocationView {
    pub grant_tag: String,
    pub key_id: String,
    pub revoked_at_ms: u64,
    pub reason: String,
    pub action: ActionHash,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct IsGrantRevokedInput {
    #[serde(default)]
    pub grant_tag: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AttestInput {
    pub challenge: String,
}

fn refuse(code: &str) -> WasmError {
    wasm_error!(WasmErrorInner::Guest(code.to_string()))
}

fn bucket_type() -> ExternResult<EntryType> {
    UnitEntryTypes::BucketMeta.try_into()
}

fn manifest_type() -> ExternResult<EntryType> {
    UnitEntryTypes::ObjectManifest.try_into()
}

fn part_type() -> ExternResult<EntryType> {
    UnitEntryTypes::ObjectPart.try_into()
}

fn revocation_type() -> ExternResult<EntryType> {
    UnitEntryTypes::GrantRevocation.try_into()
}

/// Deterministic path anchor for bucket + object key lookups and pagination.
pub fn manifest_anchor(bucket: &str, key: &str) -> String {
    format!("happbucket/{bucket}/{key}")
}

/// Deterministic path anchor for Mode A parts.
pub fn part_anchor(bucket: &str, key: &str, upload_id: &str, part_number: u32) -> String {
    format!("happbucket-part/{bucket}/{key}/{upload_id}/{part_number:05}")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Encode an opaque continuation cursor from the last emitted S3 token (key or common prefix).
pub fn encode_cursor(token: &str) -> String {
    let mut hex = String::with_capacity(token.len() * 2);
    for b in token.as_bytes() {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("hb1:{hex}")
}

/// Decode a continuation cursor produced by `encode_cursor`.
pub fn decode_cursor(cursor: &str) -> Result<String, &'static str> {
    let hex = cursor
        .strip_prefix("hb1:")
        .ok_or("cursor_prefix_invalid")?;
    if hex.len() % 2 != 0 {
        return Err("cursor_length_invalid");
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "cursor_utf8_invalid")?;
        let val = u8::from_str_radix(s, 16).map_err(|_| "cursor_hex_invalid")?;
        bytes.push(val);
    }
    String::from_utf8(bytes).map_err(|_| "cursor_utf8_invalid")
}

/// S3-compatible lexicographical listing, prefix/delimiter grouping, and cursor pagination.
pub fn paginate_manifests(
    bucket: &str,
    live: Vec<ManifestView>,
    prefix: &str,
    delimiter: Option<&str>,
    cursor: Option<&str>,
    limit: u32,
) -> Result<ListManifestsOutput, &'static str> {
    let max_keys = limit.clamp(1, 1000) as usize;
    let after_token = match cursor {
        Some(c) if !c.is_empty() => Some(decode_cursor(c)?),
        _ => None,
    };

    // Deduplicate by key (keeping newest by created_at_ms if multiple live entries exist).
    let mut by_key: BTreeMap<String, ManifestView> = BTreeMap::new();
    for item in live {
        if item.bucket != bucket || !item.key.starts_with(prefix) {
            continue;
        }
        match by_key.get(&item.key) {
            Some(prev) if prev.created_at_ms > item.created_at_ms => {}
            _ => {
                by_key.insert(item.key.clone(), item);
            }
        }
    }

    #[derive(Clone)]
    enum ListItem {
        Object(String, ManifestView),
        Prefix(String),
    }

    impl ListItem {
        fn sort_key(&self) -> &str {
            match self {
                ListItem::Object(k, _) => k.as_str(),
                ListItem::Prefix(p) => p.as_str(),
            }
        }
    }

    let mut seen_prefixes: BTreeSet<String> = BTreeSet::new();
    let mut items: Vec<ListItem> = Vec::new();

    for (key, view) in by_key {
        if let Some(delim) = delimiter.filter(|d| !d.is_empty()) {
            let rest = &key[prefix.len()..];
            if let Some(idx) = rest.find(delim) {
                let cp = format!("{}{}", prefix, &rest[..idx + delim.len()]);
                if seen_prefixes.insert(cp.clone()) {
                    items.push(ListItem::Prefix(cp));
                }
                continue;
            }
        }
        items.push(ListItem::Object(key, view));
    }

    items.sort_by(|a, b| a.sort_key().cmp(b.sort_key()));

    let filtered: Vec<ListItem> = match after_token {
        Some(ref marker) => items
            .into_iter()
            .filter(|item| item.sort_key() > marker.as_str())
            .collect(),
        None => items,
    };

    let is_truncated = filtered.len() > max_keys;
    let page: Vec<ListItem> = filtered.into_iter().take(max_keys).collect();
    let next_cursor = if is_truncated {
        page.last().map(|last| encode_cursor(last.sort_key()))
    } else {
        None
    };

    let mut manifests = Vec::new();
    let mut common_prefixes = Vec::new();
    for item in page {
        match item {
            ListItem::Object(_, view) => manifests.push(view),
            ListItem::Prefix(cp) => common_prefixes.push(cp),
        }
    }

    Ok(ListManifestsOutput {
        bucket: bucket.to_string(),
        prefix: prefix.to_string(),
        delimiter: delimiter.map(|s| s.to_string()),
        manifests,
        common_prefixes,
        is_truncated,
        next_cursor,
    })
}

fn retired_actions() -> ExternResult<HashSet<ActionHash>> {
    let mut retired = HashSet::new();
    for record in query(ChainQueryFilter::new().action_type(ActionType::Delete))? {
        if let ActionData::Delete(delete) = &record.action().data {
            retired.insert(delete.deletes_address.clone());
        }
    }
    Ok(retired)
}

fn load_bucket(bucket: &str) -> ExternResult<Option<BucketView>> {
    check_bucket_name(bucket).map_err(refuse)?;
    let retired = retired_actions()?;
    let mut found: Option<BucketView> = None;
    for record in query(
        ChainQueryFilter::new()
            .entry_type(bucket_type()?)
            .action_type(ActionType::Create),
    )? {
        let action = record.action_address().clone();
        if retired.contains(&action) {
            continue;
        }
        let Some(rec) = get(action.clone(), GetOptions::local())? else {
            continue;
        };
        let Some(meta) = rec
            .entry()
            .to_app_option::<BucketMeta>()
            .map_err(|e| wasm_error!(e))?
        else {
            continue;
        };
        if meta.bucket == bucket {
            found = Some(BucketView {
                bucket: meta.bucket,
                created_at_ms: meta.created_at_ms,
                versioning: meta.versioning,
                default_retention_days: meta.default_retention_days,
                action,
            });
        }
    }
    Ok(found)
}

fn live_manifests(bucket_filter: Option<&str>) -> ExternResult<(Vec<ManifestView>, u64)> {
    let retired = retired_actions()?;
    let mut live = Vec::new();
    let mut retired_count: u64 = 0;

    for record in query(
        ChainQueryFilter::new()
            .entry_type(manifest_type()?)
            .action_type(ActionType::Create),
    )? {
        let action = record.action_address().clone();
        let is_retired = retired.contains(&action);
        let Some(rec) = get(action.clone(), GetOptions::local())? else {
            continue;
        };
        let Some(m) = rec
            .entry()
            .to_app_option::<ObjectManifest>()
            .map_err(|e| wasm_error!(e))?
        else {
            continue;
        };
        if let Some(b) = bucket_filter {
            if m.bucket != b {
                continue;
            }
        }
        if is_retired {
            retired_count += 1;
            continue;
        }
        let anchor = manifest_anchor(&m.bucket, &m.key);
        live.push(ManifestView {
            bucket: m.bucket,
            key: m.key,
            version_id: m.version_id,
            etag: m.etag,
            size_bytes: m.size_bytes,
            plaintext_sha256: m.plaintext_sha256,
            blake3_root: m.blake3_root,
            content_type: m.content_type,
            blob_ref: m.blob_ref,
            chunk_size_bytes: m.chunk_size_bytes,
            wrapped_dek: m.wrapped_dek,
            created_at_ms: m.created_at_ms,
            anchor,
            action,
        });
    }
    Ok((live, retired_count))
}

#[hdk_extern]
pub fn create_bucket(input: CreateBucketInput) -> ExternResult<BucketView> {
    let meta = BucketMeta {
        bucket: input.bucket.clone(),
        created_at_ms: input.created_at_ms,
        versioning: input.versioning,
        default_retention_days: input.default_retention_days,
    };
    check_bucket_meta(&meta).map_err(refuse)?;
    if let Some(existing) = load_bucket(&meta.bucket)? {
        return Ok(existing);
    }
    let action = create_entry(EntryTypes::BucketMeta(meta.clone()))?;
    Ok(BucketView {
        bucket: meta.bucket,
        created_at_ms: meta.created_at_ms,
        versioning: meta.versioning,
        default_retention_days: meta.default_retention_days,
        action,
    })
}

#[hdk_extern]
pub fn get_bucket(bucket: String) -> ExternResult<Option<BucketView>> {
    load_bucket(&bucket)
}

#[hdk_extern]
pub fn put_manifest(input: PutManifestInput) -> ExternResult<ManifestView> {
    let manifest = ObjectManifest {
        bucket: input.bucket,
        key: input.key,
        version_id: input.version_id,
        etag: input.etag,
        size_bytes: input.size_bytes,
        plaintext_sha256: input.plaintext_sha256,
        blake3_root: input.blake3_root,
        content_type: input.content_type,
        blob_ref: input.blob_ref,
        chunk_size_bytes: input.chunk_size_bytes,
        wrapped_dek: input.wrapped_dek,
        created_at_ms: input.created_at_ms,
    };
    check_manifest(&manifest).map_err(refuse)?;

    if input.replace_existing {
        let (live, _) = live_manifests(Some(&manifest.bucket))?;
        for prev in live.into_iter().filter(|m| m.key == manifest.key) {
            delete_entry(prev.action)?;
        }
    }

    let action = create_entry(EntryTypes::ObjectManifest(manifest.clone()))?;
    let anchor = manifest_anchor(&manifest.bucket, &manifest.key);
    Ok(ManifestView {
        bucket: manifest.bucket,
        key: manifest.key,
        version_id: manifest.version_id,
        etag: manifest.etag,
        size_bytes: manifest.size_bytes,
        plaintext_sha256: manifest.plaintext_sha256,
        blake3_root: manifest.blake3_root,
        content_type: manifest.content_type,
        blob_ref: manifest.blob_ref,
        chunk_size_bytes: manifest.chunk_size_bytes,
        wrapped_dek: manifest.wrapped_dek,
        created_at_ms: manifest.created_at_ms,
        anchor,
        action,
    })
}

#[hdk_extern]
pub fn get_manifest(input: GetManifestInput) -> ExternResult<Option<ManifestView>> {
    check_bucket_name(&input.bucket).map_err(refuse)?;
    check_object_key(&input.key).map_err(refuse)?;
    let (live, _) = live_manifests(Some(&input.bucket))?;
    let found = live
        .into_iter()
        .rev()
        .find(|m| {
            m.key == input.key
                && match &input.version_id {
                    Some(v) => &m.version_id == v,
                    None => true,
                }
        });
    Ok(found)
}

#[hdk_extern]
pub fn list_manifests(input: ListManifestsInput) -> ExternResult<ListManifestsOutput> {
    check_bucket_name(&input.bucket).map_err(refuse)?;
    let (live, _) = live_manifests(Some(&input.bucket))?;
    let prefix = input.prefix.unwrap_or_default();
    let limit = input.limit.unwrap_or(1000);
    paginate_manifests(
        &input.bucket,
        live,
        &prefix,
        input.delimiter.as_deref(),
        input.cursor.as_deref(),
        limit,
    )
    .map_err(refuse)
}

#[hdk_extern]
pub fn retire_manifest(input: RetireManifestInput) -> ExternResult<bool> {
    check_bucket_name(&input.bucket).map_err(refuse)?;
    check_object_key(&input.key).map_err(refuse)?;
    let (live, _) = live_manifests(Some(&input.bucket))?;
    let mut retired = false;
    for view in live.into_iter().filter(|m| {
        m.key == input.key
            && match &input.version_id {
                Some(v) => &m.version_id == v,
                None => true,
            }
    }) {
        delete_entry(view.action)?;
        retired = true;
    }
    Ok(retired)
}

#[hdk_extern]
pub fn bucket_usage(bucket: String) -> ExternResult<BucketUsage> {
    check_bucket_name(&bucket).map_err(refuse)?;
    let (live, retired_objects) = live_manifests(Some(&bucket))?;
    let mut seen_keys = HashSet::new();
    let mut live_bytes: u64 = 0;
    for m in &live {
        if seen_keys.insert(m.key.clone()) {
            live_bytes = live_bytes.saturating_add(m.size_bytes);
        }
    }

    let mut parts_count: u64 = 0;
    let mut part_bytes: u64 = 0;
    for record in query(
        ChainQueryFilter::new()
            .entry_type(part_type()?)
            .action_type(ActionType::Create),
    )? {
        if let Some(rec) = get(record.action_address().clone(), GetOptions::local())? {
            if let Some(part) = rec
                .entry()
                .to_app_option::<ObjectPart>()
                .map_err(|e| wasm_error!(e))?
            {
                if part.bucket == bucket {
                    parts_count += 1;
                    part_bytes = part_bytes.saturating_add(part.data.len() as u64);
                }
            }
        }
    }

    Ok(BucketUsage {
        bucket,
        live_objects: seen_keys.len() as u64,
        live_bytes,
        retired_objects,
        parts_count,
        part_bytes,
    })
}

#[hdk_extern]
pub fn put_part(input: PutPartInput) -> ExternResult<PartView> {
    let actual_sha = sha256_hex(&input.data);
    if actual_sha != input.sha256 {
        return Err(refuse("part_sha256_mismatch"));
    }
    let size_bytes = input.data.len() as u64;
    let part = ObjectPart {
        bucket: input.bucket,
        key: input.key,
        upload_id: input.upload_id,
        part_number: input.part_number,
        data: input.data,
        sha256: input.sha256,
    };
    check_part(&part).map_err(refuse)?;
    let entry_hash = hash_entry(&part)?;
    let action = create_entry(EntryTypes::ObjectPart(part.clone()))?;
    Ok(PartView {
        bucket: part.bucket,
        key: part.key,
        upload_id: part.upload_id,
        part_number: part.part_number,
        size_bytes,
        sha256: part.sha256,
        entry_hash,
        action,
    })
}

#[hdk_extern]
pub fn get_part(input: GetPartInput) -> ExternResult<Option<ObjectPart>> {
    check_bucket_name(&input.bucket).map_err(refuse)?;
    check_object_key(&input.key).map_err(refuse)?;
    if let Some(hash) = input.entry_hash {
        if let Some(rec) = get(hash, GetOptions::local())? {
            let part = rec
                .entry()
                .to_app_option::<ObjectPart>()
                .map_err(|e| wasm_error!(e))?;
            if let Some(p) = part {
                if p.bucket == input.bucket
                    && p.key == input.key
                    && p.upload_id == input.upload_id
                    && p.part_number == input.part_number
                {
                    return Ok(Some(p));
                }
            }
        }
        return Ok(None);
    }

    for record in query(
        ChainQueryFilter::new()
            .entry_type(part_type()?)
            .action_type(ActionType::Create),
    )?
    .into_iter()
    .rev()
    {
        if let Some(rec) = get(record.action_address().clone(), GetOptions::local())? {
            if let Some(part) = rec
                .entry()
                .to_app_option::<ObjectPart>()
                .map_err(|e| wasm_error!(e))?
            {
                if part.bucket == input.bucket
                    && part.key == input.key
                    && part.upload_id == input.upload_id
                    && part.part_number == input.part_number
                {
                    return Ok(Some(part));
                }
            }
        }
    }
    Ok(None)
}

#[hdk_extern]
pub fn revoke_grant(input: RevokeGrantInput) -> ExternResult<GrantRevocationView> {
    let rev = GrantRevocation {
        grant_tag: input.grant_tag,
        key_id: input.key_id,
        revoked_at_ms: input.revoked_at_ms,
        reason: input.reason,
    };
    check_grant_revocation(&rev).map_err(refuse)?;
    let action = create_entry(EntryTypes::GrantRevocation(rev.clone()))?;
    Ok(GrantRevocationView {
        grant_tag: rev.grant_tag,
        key_id: rev.key_id,
        revoked_at_ms: rev.revoked_at_ms,
        reason: rev.reason,
        action,
    })
}

#[hdk_extern]
pub fn is_grant_revoked(input: IsGrantRevokedInput) -> ExternResult<bool> {
    if input.grant_tag.is_none() && input.key_id.is_none() {
        return Err(refuse("revocation_query_empty"));
    }
    let retired = retired_actions()?;
    for record in query(
        ChainQueryFilter::new()
            .entry_type(revocation_type()?)
            .action_type(ActionType::Create),
    )? {
        let action = record.action_address().clone();
        if retired.contains(&action) {
            continue;
        }
        if let Some(rec) = get(action, GetOptions::local())? {
            if let Some(rev) = rec
                .entry()
                .to_app_option::<GrantRevocation>()
                .map_err(|e| wasm_error!(e))?
            {
                let tag_matches = input
                    .grant_tag
                    .as_ref()
                    .map_or(true, |t| t == &rev.grant_tag);
                let key_matches = input.key_id.as_ref().map_or(true, |k| k == &rev.key_id);
                if tag_matches && key_matches {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

#[hdk_extern]
pub fn attest(input: AttestInput) -> ExternResult<Signature> {
    if !input.challenge.starts_with("happbucket-cell-attestation/1\n")
        || input.challenge.len() > 2048
    {
        return Err(refuse("attest_challenge_invalid"));
    }
    sign_raw(agent_info()?.agent_initial_pubkey, input.challenge.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_action(seed: u8) -> ActionHash {
        ActionHash::from_raw_36(vec![seed; 36])
    }

    fn mk_manifest(bucket: &str, key: &str, created_at_ms: u64) -> ManifestView {
        ManifestView {
            bucket: bucket.into(),
            key: key.into(),
            version_id: format!("v-{created_at_ms}"),
            etag: "\"etag\"".into(),
            size_bytes: 128,
            plaintext_sha256: "a".repeat(64),
            blake3_root: "b".repeat(64),
            content_type: "application/octet-stream".into(),
            blob_ref: format!("blob://{key}"),
            chunk_size_bytes: 4 * 1024 * 1024,
            wrapped_dek: "v1:dek".into(),
            created_at_ms,
            anchor: manifest_anchor(bucket, key),
            action: fake_action((created_at_ms & 0xff) as u8),
        }
    }

    #[test]
    fn anchors_and_cursor_roundtrip() {
        assert_eq!(
            manifest_anchor("media", "photos/2026/img.jpg"),
            "happbucket/media/photos/2026/img.jpg"
        );
        assert_eq!(
            part_anchor("media", "video.mp4", "up-99", 3),
            "happbucket-part/media/video.mp4/up-99/00003"
        );
        let c = encode_cursor("photos/2026/");
        assert_eq!(decode_cursor(&c), Ok("photos/2026/".to_string()));
        assert!(decode_cursor("bad").is_err());
    }

    #[test]
    fn sha256_helper_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn paginate_prefix_delimiter_and_cursor() {
        let items = vec![
            mk_manifest("b1", "a/1.txt", 1),
            mk_manifest("b1", "a/2.txt", 2),
            mk_manifest("b1", "b/1.txt", 3),
            mk_manifest("b1", "root.txt", 4),
            mk_manifest("other", "x.txt", 5),
        ];

        // Delimiter "/" at root should yield common_prefixes ["a/", "b/"] and object ["root.txt"]
        let page1 = paginate_manifests("b1", items.clone(), "", Some("/"), None, 2).unwrap();
        assert_eq!(page1.common_prefixes, vec!["a/", "b/"]);
        assert!(page1.manifests.is_empty());
        assert!(page1.is_truncated);
        assert!(page1.next_cursor.is_some());

        let page2 = paginate_manifests(
            "b1",
            items.clone(),
            "",
            Some("/"),
            page1.next_cursor.as_deref(),
            2,
        )
        .unwrap();
        assert!(page2.common_prefixes.is_empty());
        assert_eq!(
            page2.manifests.iter().map(|m| m.key.as_str()).collect::<Vec<_>>(),
            vec!["root.txt"]
        );
        assert!(!page2.is_truncated);
        assert_eq!(page2.next_cursor, None);

        // Prefix "a/" without delimiter returns both objects
        let sub = paginate_manifests("b1", items, "a/", None, None, 10).unwrap();
        assert_eq!(
            sub.manifests.iter().map(|m| m.key.as_str()).collect::<Vec<_>>(),
            vec!["a/1.txt", "a/2.txt"]
        );
    }
}
