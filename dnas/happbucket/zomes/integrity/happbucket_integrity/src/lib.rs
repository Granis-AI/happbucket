//! Integrity zome for hAppBucket (`0.7.1` / `hdi 0.8.1`).
//!
//! All entries are PRIVATE on the agent's own source chain so bucket metadata,
//! object manifests, Mode A 1 MiB chain parts, and grant revocations stay under
//! the agent's custody without leaking object keys to the public DHT.

use hdi::prelude::*;

/// Maximum Mode A chain part payload (`1 MiB`), safely below Holochain's entry ceiling.
pub const PART_MAX_BYTES: usize = 1024 * 1024;
/// Maximum Mode B chunk size (`64 MiB`), default `4 MiB`.
pub const CHUNK_MAX_BYTES: u32 = 64 * 1024 * 1024;
pub const MAX_KEY_BYTES: usize = 1024;
pub const MAX_VERSION_ID_BYTES: usize = 128;
pub const MAX_ETAG_BYTES: usize = 128;
pub const MAX_CONTENT_TYPE_BYTES: usize = 256;
pub const MAX_BLOB_REF_BYTES: usize = 512;
pub const MAX_WRAPPED_DEK_BYTES: usize = 4096;
pub const MAX_UPLOAD_ID_BYTES: usize = 128;
pub const MAX_GRANT_TAG_BYTES: usize = 128;
pub const MAX_KEY_ID_BYTES: usize = 128;
pub const MAX_REASON_BYTES: usize = 512;
pub const MAX_PART_NUMBER: u32 = 10_000;

#[hdk_entry_helper]
#[derive(Clone, PartialEq, Eq)]
pub struct BucketMeta {
    pub bucket: String,
    pub created_at_ms: u64,
    pub versioning: String,
    pub default_retention_days: Option<u32>,
}

#[hdk_entry_helper]
#[derive(Clone, PartialEq, Eq)]
pub struct ObjectManifest {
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
}

#[hdk_entry_helper]
#[derive(Clone, PartialEq, Eq)]
pub struct ObjectPart {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub part_number: u32,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub sha256: String,
}

#[hdk_entry_helper]
#[derive(Clone, PartialEq, Eq)]
pub struct GrantRevocation {
    pub grant_tag: String,
    pub key_id: String,
    pub revoked_at_ms: u64,
    pub reason: String,
}

#[hdk_entry_types]
#[unit_enum(UnitEntryTypes)]
pub enum EntryTypes {
    #[entry_type(visibility = "private")]
    BucketMeta(BucketMeta),
    #[entry_type(visibility = "private")]
    ObjectManifest(ObjectManifest),
    #[entry_type(visibility = "private")]
    ObjectPart(ObjectPart),
    #[entry_type(visibility = "private")]
    GrantRevocation(GrantRevocation),
}

fn invalid(reason: &str) -> ExternResult<ValidateCallbackResult> {
    Ok(ValidateCallbackResult::Invalid(reason.to_string()))
}

pub fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_ipv4_dotted_quad(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

/// Validates S3-compatible bucket naming rules (3..=63 chars, lowercase alphanumeric, `.`, `-`).
pub fn check_bucket_name(bucket: &str) -> Result<(), &'static str> {
    let bytes = bucket.as_bytes();
    if bytes.len() < 3 || bytes.len() > 63 {
        return Err("bucket_name_length_invalid");
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        || !matches!(bytes[bytes.len() - 1], b'a'..=b'z' | b'0'..=b'9')
    {
        return Err("bucket_name_boundary_invalid");
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
    {
        return Err("bucket_name_chars_invalid");
    }
    if bucket.contains("..") {
        return Err("bucket_name_consecutive_dots");
    }
    if is_ipv4_dotted_quad(bucket) {
        return Err("bucket_name_ip_disallowed");
    }
    Ok(())
}

/// Validates S3 object keys (1..=1024 UTF-8 bytes, no NUL/control bytes, no leading `/` or `..` segments).
pub fn check_object_key(key: &str) -> Result<(), &'static str> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err("object_key_length_invalid");
    }
    if key.starts_with('/') {
        return Err("object_key_leading_slash");
    }
    if key.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err("object_key_control_char");
    }
    if key.split('/').any(|seg| seg == "..") {
        return Err("object_key_traversal_disallowed");
    }
    Ok(())
}

pub fn check_bucket_meta(meta: &BucketMeta) -> Result<(), &'static str> {
    check_bucket_name(&meta.bucket)?;
    if meta.created_at_ms == 0 {
        return Err("bucket_created_at_zero");
    }
    if !matches!(
        meta.versioning.as_str(),
        "Disabled" | "Enabled" | "Suspended"
    ) {
        return Err("bucket_versioning_invalid");
    }
    Ok(())
}

pub fn check_manifest(manifest: &ObjectManifest) -> Result<(), &'static str> {
    check_bucket_name(&manifest.bucket)?;
    check_object_key(&manifest.key)?;
    if manifest.version_id.is_empty() || manifest.version_id.len() > MAX_VERSION_ID_BYTES {
        return Err("manifest_version_id_invalid");
    }
    if manifest.etag.is_empty() || manifest.etag.len() > MAX_ETAG_BYTES {
        return Err("manifest_etag_invalid");
    }
    if !is_lower_hex_64(&manifest.plaintext_sha256) {
        return Err("manifest_plaintext_sha256_invalid");
    }
    if !is_lower_hex_64(&manifest.blake3_root) {
        return Err("manifest_blake3_root_invalid");
    }
    if manifest.content_type.is_empty() || manifest.content_type.len() > MAX_CONTENT_TYPE_BYTES {
        return Err("manifest_content_type_invalid");
    }
    if manifest.blob_ref.is_empty() || manifest.blob_ref.len() > MAX_BLOB_REF_BYTES {
        return Err("manifest_blob_ref_invalid");
    }
    if manifest.chunk_size_bytes == 0 || manifest.chunk_size_bytes > CHUNK_MAX_BYTES {
        return Err("manifest_chunk_size_invalid");
    }
    if manifest.wrapped_dek.len() > MAX_WRAPPED_DEK_BYTES {
        return Err("manifest_wrapped_dek_too_large");
    }
    if manifest.created_at_ms == 0 {
        return Err("manifest_created_at_zero");
    }
    Ok(())
}

pub fn check_part(part: &ObjectPart) -> Result<(), &'static str> {
    check_bucket_name(&part.bucket)?;
    check_object_key(&part.key)?;
    if part.upload_id.is_empty() || part.upload_id.len() > MAX_UPLOAD_ID_BYTES {
        return Err("part_upload_id_invalid");
    }
    if part.part_number == 0 || part.part_number > MAX_PART_NUMBER {
        return Err("part_number_out_of_bounds");
    }
    if part.data.is_empty() || part.data.len() > PART_MAX_BYTES {
        return Err("part_size_out_of_bounds");
    }
    if !is_lower_hex_64(&part.sha256) {
        return Err("part_sha256_invalid");
    }
    Ok(())
}

pub fn check_grant_revocation(rev: &GrantRevocation) -> Result<(), &'static str> {
    if rev.grant_tag.is_empty() || rev.grant_tag.len() > MAX_GRANT_TAG_BYTES {
        return Err("revocation_grant_tag_invalid");
    }
    if rev.key_id.is_empty() || rev.key_id.len() > MAX_KEY_ID_BYTES {
        return Err("revocation_key_id_invalid");
    }
    if rev.revoked_at_ms == 0 {
        return Err("revocation_timestamp_zero");
    }
    if rev.reason.len() > MAX_REASON_BYTES {
        return Err("revocation_reason_too_long");
    }
    Ok(())
}

fn check_entry(entry: &EntryTypes) -> ExternResult<ValidateCallbackResult> {
    let res = match entry {
        EntryTypes::BucketMeta(meta) => check_bucket_meta(meta),
        EntryTypes::ObjectManifest(manifest) => check_manifest(manifest),
        EntryTypes::ObjectPart(part) => check_part(part),
        EntryTypes::GrantRevocation(rev) => check_grant_revocation(rev),
    };
    match res {
        Ok(()) => Ok(ValidateCallbackResult::Valid),
        Err(reason) => invalid(reason),
    }
}

#[hdk_extern]
pub fn validate(op: Op) -> ExternResult<ValidateCallbackResult> {
    match op.flattened::<EntryTypes, ()>()? {
        FlatOp::CreateRecord(OpRecord::CreateEntry { app_entry, .. })
        | FlatOp::CreateEntry(OpEntry::CreateEntry { app_entry, .. }) => check_entry(&app_entry),
        FlatOp::CreateRecord(OpRecord::UpdateEntry { .. })
        | FlatOp::CreateRecord(OpRecord::UpdatePrivateEntry { .. })
        | FlatOp::CreateEntry(OpEntry::UpdateEntry { .. })
        | FlatOp::Update(_) => invalid("entries_are_immutable"),
        FlatOp::CreateRecord(OpRecord::DeleteEntry { action }) => {
            let original = must_get_action(action.data.deletes_address.clone())?;
            if original.action().author() != &action.header.author {
                return invalid("retire_by_non_author");
            }
            Ok(ValidateCallbackResult::Valid)
        }
        _ => Ok(ValidateCallbackResult::Valid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zero_hex() -> String {
        "a".repeat(64)
    }

    #[test]
    fn bucket_name_validation() {
        assert!(check_bucket_name("my-bucket-01.prod").is_ok());
        assert!(check_bucket_name("abc").is_ok());
        assert!(check_bucket_name("ab").is_err());
        assert!(check_bucket_name(&"a".repeat(64)).is_err());
        assert!(check_bucket_name("MyBucket").is_err());
        assert!(check_bucket_name("-bad").is_err());
        assert!(check_bucket_name("bad-").is_err());
        assert!(check_bucket_name("bad..dots").is_err());
        assert!(check_bucket_name("192.168.1.1").is_err());
    }

    #[test]
    fn object_key_validation() {
        assert!(check_object_key("docs/2026/report.pdf").is_ok());
        assert!(check_object_key("a").is_ok());
        assert!(check_object_key("").is_err());
        assert!(check_object_key("/leading-slash").is_err());
        assert!(check_object_key("a/../b").is_err());
        assert!(check_object_key("bad\0key").is_err());
        assert!(check_object_key(&"x".repeat(MAX_KEY_BYTES + 1)).is_err());
    }

    #[test]
    fn manifest_validation() {
        let valid = ObjectManifest {
            bucket: "vault-01".into(),
            key: "backups/db.tar.zst".into(),
            version_id: "v1".into(),
            etag: "\"abc123\"".into(),
            size_bytes: 1024,
            plaintext_sha256: zero_hex(),
            blake3_root: zero_hex(),
            content_type: "application/octet-stream".into(),
            blob_ref: "blob://sha256/abc".into(),
            chunk_size_bytes: 4 * 1024 * 1024,
            wrapped_dek: "v1:dek".into(),
            created_at_ms: 1_700_000_000_000,
        };
        assert!(check_manifest(&valid).is_ok());

        let mut bad_hash = valid.clone();
        bad_hash.plaintext_sha256 = "not-hex".into();
        assert_eq!(check_manifest(&bad_hash), Err("manifest_plaintext_sha256_invalid"));

        let mut bad_chunk = valid.clone();
        bad_chunk.chunk_size_bytes = 0;
        assert_eq!(check_manifest(&bad_chunk), Err("manifest_chunk_size_invalid"));
    }

    #[test]
    fn part_validation() {
        let valid = ObjectPart {
            bucket: "vault-01".into(),
            key: "large.bin".into(),
            upload_id: "upload-1".into(),
            part_number: 1,
            data: vec![1, 2, 3, 4],
            sha256: zero_hex(),
        };
        assert!(check_part(&valid).is_ok());

        let mut oversized = valid.clone();
        oversized.data = vec![0u8; PART_MAX_BYTES + 1];
        assert_eq!(check_part(&oversized), Err("part_size_out_of_bounds"));

        let mut bad_part_no = valid.clone();
        bad_part_no.part_number = 0;
        assert_eq!(check_part(&bad_part_no), Err("part_number_out_of_bounds"));
    }

    #[test]
    fn grant_revocation_validation() {
        let valid = GrantRevocation {
            grant_tag: "happbucket-s3".into(),
            key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            revoked_at_ms: 1_700_000_000_000,
            reason: "rotated key".into(),
        };
        assert!(check_grant_revocation(&valid).is_ok());

        let mut bad = valid.clone();
        bad.key_id = String::new();
        assert_eq!(check_grant_revocation(&bad), Err("revocation_key_id_invalid"));
    }
}
