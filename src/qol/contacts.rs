//! Encrypted `ContactProfile` store (`ContactBook`) and pure-Rust `.vcf` / `.csv` import/export.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::cbor::{from_det_slice, to_det_vec};
use crate::limits::{
    MAX_CONTACT_CUSTOM_FIELDS, MAX_CONTACT_NOTES_BYTES, MAX_CONTACT_TAGS, MAX_CONTACT_TEXT_BYTES,
    MAX_CONTACTS, MAX_IMPORT_FILE_BYTES, MAX_RELAY_HINTS, MAX_STORAGE_VALUE_BYTES,
};
use crate::qol::QolError;
use crate::storage::EncryptedRedbStorage;

const CONTACTS_META_KEY: &[u8] = b"mesh/chat/qol/contacts/v1";

/// Verification trust level recorded for a [`ContactProfile`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustLevel {
    /// Trust-on-first-use without out-of-band verification.
    #[default]
    UnverifiedTofu,
    /// Verified by comparing [`crate::qol::SafetyNumber`] out-of-band.
    VerifiedSafetyNumber,
    /// Verified in person via QR code scan.
    VerifiedInPersonQr,
}

/// Encrypted address-book profile for a Mesh persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactProfile {
    /// Persona Ed25519 verifying key.
    #[serde(with = "serde_bytes")]
    pub persona_pk: [u8; 32],
    /// Primary display name.
    pub display_name: String,
    /// Optional short nickname or handle.
    pub nickname: Option<String>,
    /// Free-form contact notes.
    pub notes: String,
    /// User-defined tags / categories.
    pub tags: Vec<String>,
    /// User-defined key-value metadata fields.
    pub custom_fields: BTreeMap<String, String>,
    /// Out-of-band verification status.
    pub trust_level: TrustLevel,
    /// Ordered `https://` or `wss://` relay hints (`0..=MAX_RELAY_HINTS`).
    pub relay_hints: Vec<String>,
    /// Optional 16-byte capability knock token.
    pub knock_token: Option<[u8; 16]>,
}

pub(crate) fn validate_relay_hint(hint: &str) -> Result<(), QolError> {
    if hint.is_empty()
        || hint.len() > 256
        || !(hint.starts_with("wss://") || hint.starts_with("https://"))
        || hint.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(QolError::InvalidContact(format!(
            "invalid relay hint: {hint}"
        )));
    }
    Ok(())
}

impl ContactProfile {
    /// Validate all field lengths, counts, and relay hint URLs.
    pub fn validate(&self) -> Result<(), QolError> {
        if self.display_name.is_empty() || self.display_name.len() > MAX_CONTACT_TEXT_BYTES {
            return Err(QolError::InvalidContact(
                "display_name must be 1..=512 bytes".into(),
            ));
        }
        if let Some(ref nick) = self.nickname
            && nick.len() > MAX_CONTACT_TEXT_BYTES
        {
            return Err(QolError::InvalidContact(
                "nickname exceeds 512 bytes".into(),
            ));
        }
        if self.notes.len() > MAX_CONTACT_NOTES_BYTES {
            return Err(QolError::InvalidContact("notes exceed 4096 bytes".into()));
        }
        if self.tags.len() > MAX_CONTACT_TAGS {
            return Err(QolError::InvalidContact("too many tags".into()));
        }
        for tag in &self.tags {
            if tag.is_empty() || tag.len() > MAX_CONTACT_TEXT_BYTES {
                return Err(QolError::InvalidContact("tag must be 1..=512 bytes".into()));
            }
        }
        if self.custom_fields.len() > MAX_CONTACT_CUSTOM_FIELDS {
            return Err(QolError::InvalidContact("too many custom fields".into()));
        }
        for (k, v) in &self.custom_fields {
            if k.is_empty() || k.len() > MAX_CONTACT_TEXT_BYTES || v.len() > MAX_CONTACT_TEXT_BYTES
            {
                return Err(QolError::InvalidContact(
                    "custom field key/value exceeds 512 bytes".into(),
                ));
            }
        }
        if self.relay_hints.len() > MAX_RELAY_HINTS {
            return Err(QolError::InvalidContact("too many relay_hints".into()));
        }
        for hint in &self.relay_hints {
            validate_relay_hint(hint)?;
        }
        Ok(())
    }
}

/// Encrypted in-vault contact book keyed by `persona_pk`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactBook {
    contacts: BTreeMap<[u8; 32], ContactProfile>,
}

impl ContactBook {
    /// Create an empty [`ContactBook`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Load the [`ContactBook`] from encrypted `storage` (returning empty if absent).
    pub fn load(storage: &EncryptedRedbStorage) -> Result<Self, QolError> {
        match storage.get_group_meta(CONTACTS_META_KEY)? {
            Some(bytes) => {
                let book: Self = from_det_slice(&bytes, MAX_STORAGE_VALUE_BYTES)?;
                for profile in book.contacts.values() {
                    profile.validate()?;
                }
                Ok(book)
            }
            None => Ok(Self::new()),
        }
    }

    /// Persist this [`ContactBook`] atomically to encrypted `storage`.
    pub fn save(&self, storage: &EncryptedRedbStorage) -> Result<(), QolError> {
        let encoded = to_det_vec(self)?;
        let tx = storage.begin_tx()?;
        storage.put_group_meta(CONTACTS_META_KEY, encoded)?;
        tx.commit()?;
        Ok(())
    }

    /// Insert or update a validated [`ContactProfile`], enforcing [`MAX_CONTACTS`] and the
    /// [`MAX_STORAGE_VALUE_BYTES`] (`2 MiB`) encoded vault ceiling without mutating on failure.
    pub fn upsert(&mut self, profile: ContactProfile) -> Result<(), QolError> {
        profile.validate()?;
        if !self.contacts.contains_key(&profile.persona_pk) && self.contacts.len() >= MAX_CONTACTS {
            return Err(QolError::InvalidContact(format!(
                "contact book at capacity ({MAX_CONTACTS})"
            )));
        }
        let mut candidate = self.clone();
        candidate.contacts.insert(profile.persona_pk, profile);
        let encoded = to_det_vec(&candidate)?;
        if encoded.len() > MAX_STORAGE_VALUE_BYTES {
            return Err(QolError::InvalidContact(
                "contact book exceeds 2 MiB storage ceiling".into(),
            ));
        }
        *self = candidate;
        Ok(())
    }

    /// Merge an imported or card-derived [`ContactProfile`] without ever downgrading
    /// [`TrustLevel`] or overwriting relay hints/knock tokens of an already-verified contact.
    pub fn merge_imported(&mut self, mut incoming: ContactProfile) -> Result<(), QolError> {
        incoming.validate()?;
        if let Some(existing) = self.contacts.get(&incoming.persona_pk) {
            let rank = |t: TrustLevel| match t {
                TrustLevel::UnverifiedTofu => 0u8,
                TrustLevel::VerifiedSafetyNumber => 1,
                TrustLevel::VerifiedInPersonQr => 2,
            };
            if rank(existing.trust_level) > rank(incoming.trust_level) {
                incoming.trust_level = existing.trust_level;
            }
            if existing.trust_level != TrustLevel::UnverifiedTofu {
                incoming.relay_hints = existing.relay_hints.clone();
                incoming.knock_token = existing.knock_token;
            }
        }
        self.upsert(incoming)
    }

    /// Look up a contact by `persona_pk`.
    pub fn get(&self, persona_pk: &[u8; 32]) -> Option<&ContactProfile> {
        self.contacts.get(persona_pk)
    }

    /// Remove a contact by `persona_pk`.
    pub fn remove(&mut self, persona_pk: &[u8; 32]) -> Option<ContactProfile> {
        self.contacts.remove(persona_pk)
    }

    /// Return all contacts in deterministic `persona_pk` order.
    pub fn list(&self) -> Vec<&ContactProfile> {
        self.contacts.values().collect()
    }

    /// Number of stored contacts.
    pub fn len(&self) -> usize {
        self.contacts.len()
    }

    /// Return `true` if the contact book is empty.
    pub fn is_empty(&self) -> bool {
        self.contacts.is_empty()
    }

    /// Update the [`TrustLevel`] for `persona_pk`, returning `true` if the contact existed.
    pub fn set_trust_level(&mut self, persona_pk: &[u8; 32], level: TrustLevel) -> bool {
        if let Some(c) = self.contacts.get_mut(persona_pk) {
            c.trust_level = level;
            true
        } else {
            false
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn from_hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.trim().as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (hex_nibble(bytes[i * 2])? << 4) | hex_nibble(bytes[i * 2 + 1])?;
    }
    Some(out)
}

fn escape_vcard_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_vcard_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(';') => out.push(';'),
                Some(',') => out.push(','),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn unfold_vcard_lines(input: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in input.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(prev) = lines.last_mut()
        {
            prev.push_str(&line[1..]);
            continue;
        }
        lines.push(line.to_string());
    }
    lines
}

/// Export validated `contacts` as a vCard 4.0 (`.vcf`) string preserving Mesh identity and
/// relay hints.
pub fn export_vcard(contacts: &[ContactProfile]) -> Result<String, QolError> {
    let mut out = String::new();
    for c in contacts {
        c.validate()?;
        let pk_hex = to_hex(&c.persona_pk);
        out.push_str("BEGIN:VCARD\r\nVERSION:4.0\r\n");
        out.push_str(&format!("FN:{}\r\n", escape_vcard_text(&c.display_name)));
        if let Some(ref nick) = c.nickname
            && !nick.is_empty()
        {
            out.push_str(&format!("NICKNAME:{}\r\n", escape_vcard_text(nick)));
        }
        if !c.notes.is_empty() {
            out.push_str(&format!("NOTE:{}\r\n", escape_vcard_text(&c.notes)));
        }
        if !c.tags.is_empty() {
            let cats = c
                .tags
                .iter()
                .map(|t| escape_vcard_text(t))
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!("CATEGORIES:{cats}\r\n"));
        }
        out.push_str(&format!("IMPP:mesh:{pk_hex}\r\n"));
        out.push_str(&format!("X-MESH-PERSONA-PK:{pk_hex}\r\n"));
        for hint in &c.relay_hints {
            out.push_str(&format!("X-MESH-RELAY-HINT:{hint}\r\n"));
        }
        out.push_str("END:VCARD\r\n");
    }
    Ok(out)
}

/// Import and validate [`ContactProfile`] entries from a vCard 3.0/4.0 (`.vcf`) string.
pub fn import_vcard(input: &str) -> Result<Vec<ContactProfile>, QolError> {
    if input.len() > MAX_IMPORT_FILE_BYTES {
        return Err(QolError::ImportError(
            "vCard input exceeds MAX_IMPORT_FILE_BYTES".into(),
        ));
    }
    let lines = unfold_vcard_lines(input);
    let mut out = Vec::new();
    let mut current: Option<ContactProfile> = None;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("BEGIN:VCARD") {
            current = Some(ContactProfile {
                persona_pk: [0u8; 32],
                display_name: String::new(),
                nickname: None,
                notes: String::new(),
                tags: Vec::new(),
                custom_fields: BTreeMap::new(),
                trust_level: TrustLevel::UnverifiedTofu,
                relay_hints: Vec::new(),
                knock_token: None,
            });
            continue;
        }
        if trimmed.eq_ignore_ascii_case("END:VCARD") {
            let profile = current.take().ok_or_else(|| {
                QolError::ImportError("unexpected END:VCARD without BEGIN:VCARD".into())
            })?;
            if profile.persona_pk == [0u8; 32] {
                return Err(QolError::ImportError(
                    "vCard missing X-MESH-PERSONA-PK / IMPP:mesh".into(),
                ));
            }
            profile.validate()?;
            if out.len() >= MAX_CONTACTS {
                return Err(QolError::ImportError(
                    "contact count exceeds maximum".into(),
                ));
            }
            out.push(profile);
            continue;
        }

        let Some(profile) = current.as_mut() else {
            continue;
        };
        let Some((raw_key, val)) = line.split_once(':') else {
            continue;
        };
        let prop = raw_key.split(';').next().unwrap_or(raw_key).trim();
        if prop.eq_ignore_ascii_case("FN") {
            let decoded = unescape_vcard_text(val);
            if decoded.len() > MAX_CONTACT_TEXT_BYTES {
                return Err(QolError::ImportError(
                    "FN exceeds MAX_CONTACT_TEXT_BYTES".into(),
                ));
            }
            profile.display_name = decoded;
        } else if prop.eq_ignore_ascii_case("NICKNAME") {
            let decoded = unescape_vcard_text(val);
            if decoded.len() > MAX_CONTACT_TEXT_BYTES {
                return Err(QolError::ImportError(
                    "NICKNAME exceeds MAX_CONTACT_TEXT_BYTES".into(),
                ));
            }
            profile.nickname = Some(decoded);
        } else if prop.eq_ignore_ascii_case("NOTE") {
            let decoded = unescape_vcard_text(val);
            if decoded.len() > MAX_CONTACT_NOTES_BYTES {
                return Err(QolError::ImportError(
                    "NOTE exceeds MAX_CONTACT_NOTES_BYTES".into(),
                ));
            }
            profile.notes = decoded;
        } else if prop.eq_ignore_ascii_case("CATEGORIES") {
            // Split on unescaped commas, enforcing MAX_CONTACT_TAGS mid-stream.
            let mut cur = String::new();
            let mut esc = false;
            for ch in val.chars() {
                if esc {
                    cur.push(ch);
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                    cur.push(ch);
                } else if ch == ',' {
                    let tag = unescape_vcard_text(cur.trim());
                    if !tag.is_empty() {
                        if profile.tags.len() >= MAX_CONTACT_TAGS {
                            return Err(QolError::ImportError(
                                "CATEGORIES exceeds MAX_CONTACT_TAGS".into(),
                            ));
                        }
                        profile.tags.push(tag);
                    }
                    cur.clear();
                } else {
                    cur.push(ch);
                }
            }
            let last = unescape_vcard_text(cur.trim());
            if !last.is_empty() {
                if profile.tags.len() >= MAX_CONTACT_TAGS {
                    return Err(QolError::ImportError(
                        "CATEGORIES exceeds MAX_CONTACT_TAGS".into(),
                    ));
                }
                profile.tags.push(last);
            }
        } else if prop.eq_ignore_ascii_case("X-MESH-PERSONA-PK") {
            profile.persona_pk = from_hex_32(val)
                .ok_or_else(|| QolError::ImportError("invalid X-MESH-PERSONA-PK hex".into()))?;
        } else if prop.eq_ignore_ascii_case("IMPP") {
            if let Some(hex) = val.trim().strip_prefix("mesh:") {
                profile.persona_pk = from_hex_32(hex)
                    .ok_or_else(|| QolError::ImportError("invalid IMPP:mesh hex".into()))?;
            }
        } else if prop.eq_ignore_ascii_case("X-MESH-RELAY-HINT") {
            if profile.relay_hints.len() >= MAX_RELAY_HINTS {
                return Err(QolError::ImportError(
                    "X-MESH-RELAY-HINT exceeds MAX_RELAY_HINTS".into(),
                ));
            }
            let hint = val.trim().to_string();
            validate_relay_hint(&hint)?;
            profile.relay_hints.push(hint);
        }
    }

    if current.is_some() {
        return Err(QolError::ImportError("unterminated VCARD block".into()));
    }
    Ok(out)
}

fn csv_neutralize_formula(field: &str) -> String {
    if field.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{field}")
    } else {
        field.to_string()
    }
}

fn csv_unneutralize_formula(field: &str) -> String {
    if let Some(rest) = field.strip_prefix('\'')
        && rest.starts_with(['=', '+', '-', '@', '\t', '\r'])
    {
        return rest.to_string();
    }
    field.to_string()
}

fn csv_escape(field: &str) -> String {
    let safe = csv_neutralize_formula(field);
    if safe.contains([',', '"', '\n', '\r']) {
        let escaped = safe.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        safe
    }
}

/// Export validated `contacts` as an RFC 4180 `.csv` string with header
/// `display_name,nickname,persona_pk_hex,notes,tags,relay_hints` and spreadsheet formula-injection
/// neutralization.
pub fn export_csv(contacts: &[ContactProfile]) -> Result<String, QolError> {
    let mut out = String::from("display_name,nickname,persona_pk_hex,notes,tags,relay_hints\r\n");
    for c in contacts {
        c.validate()?;
        let row = [
            csv_escape(&c.display_name),
            csv_escape(c.nickname.as_deref().unwrap_or("")),
            csv_escape(&to_hex(&c.persona_pk)),
            csv_escape(&c.notes),
            csv_escape(&c.tags.join(";")),
            csv_escape(&c.relay_hints.join(";")),
        ]
        .join(",");
        out.push_str(&row);
        out.push_str("\r\n");
    }
    Ok(out)
}

fn parse_csv_rows(input: &str) -> Result<Vec<Vec<String>>, QolError> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(ch),
            }
        }
    }
    if in_quotes {
        return Err(QolError::ImportError("unterminated CSV quote".into()));
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Ok(rows)
}

/// Import and validate [`ContactProfile`] entries from an RFC 4180 `.csv` string.
pub fn import_csv(input: &str) -> Result<Vec<ContactProfile>, QolError> {
    if input.len() > MAX_IMPORT_FILE_BYTES {
        return Err(QolError::ImportError(
            "CSV input exceeds MAX_IMPORT_FILE_BYTES".into(),
        ));
    }
    let rows = parse_csv_rows(input)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let header = &rows[0];
    if header.len() < 6
        || header[0].trim() != "display_name"
        || header[2].trim() != "persona_pk_hex"
    {
        return Err(QolError::ImportError("invalid CSV header".into()));
    }
    let mut out = Vec::new();
    for cols in rows.iter().skip(1) {
        if cols.len() < 6 {
            return Err(QolError::ImportError(
                "CSV row has fewer than 6 columns".into(),
            ));
        }
        let pk = from_hex_32(&cols[2])
            .ok_or_else(|| QolError::ImportError("invalid persona_pk_hex in CSV".into()))?;
        let display_name = csv_unneutralize_formula(&cols[0]);
        let nick_raw = csv_unneutralize_formula(&cols[1]);
        let nickname = if nick_raw.is_empty() {
            None
        } else {
            Some(nick_raw)
        };
        let notes = csv_unneutralize_formula(&cols[3]);
        let tags_str = csv_unneutralize_formula(&cols[4]);
        let tags = tags_str
            .split(';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let relay_hints = cols[5]
            .split(';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let profile = ContactProfile {
            persona_pk: pk,
            display_name,
            nickname,
            notes,
            tags,
            custom_fields: BTreeMap::new(),
            trust_level: TrustLevel::UnverifiedTofu,
            relay_hints,
            knock_token: None,
        };
        profile.validate()?;
        if out.len() >= MAX_CONTACTS {
            return Err(QolError::ImportError(
                "contact count exceeds maximum".into(),
            ));
        }
        out.push(profile);
    }
    Ok(out)
}
