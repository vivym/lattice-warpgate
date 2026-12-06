//! Protocol-level SSH file-transfer policy.
//!
//! Lattice is the authority; Warpgate only enforces the exported snapshot. The
//! snapshot is intentionally a small JSON file so a control-plane outage or an
//! unreadable file can fail closed without a second network dependency:
//!
//! ```json
//! {
//!   "default": false,
//!   "rules": [
//!     {"user":"ym@sota.wiki","target":"m-abc",
//!      "protocol":"scp","direction":"upload","allow":true}
//!   ]
//! }
//! ```
//!
//! `user`/`target` may be `"*"`. `protocol` is `scp`, `rsync` or `*`;
//! `direction` is `upload`, `download` or `*`. Only SCP/rsync server-mode
//! commands and the SFTP subsystem are classified; shell commands (including
//! `cat`/`tar`) are deliberately allowed and audited by session recording.

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use tracing::{info, warn};

use super::exec_recording::is_scp_transfer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Protocol {
    Scp,
    Rsync,
    Sftp,
}

impl Protocol {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Scp => "scp",
            Self::Rsync => "rsync",
            Self::Sftp => "sftp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Direction {
    Upload,
    Download,
}

impl Direction {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

#[derive(Debug, Deserialize)]
struct PolicyFile {
    #[serde(default)]
    default: bool,
    #[serde(default)]
    rules: Vec<Rule>,
    #[serde(default)]
    version: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct Rule {
    #[serde(default = "star")]
    user: String,
    #[serde(default = "star")]
    target: String,
    #[serde(default = "star")]
    protocol: String,
    #[serde(default = "star")]
    direction: String,
    allow: bool,
    #[serde(default)]
    max_bytes: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct SignedEnvelope {
    payload: String,
    signature: String,
    policy_hash: String,
}

#[derive(Debug, Deserialize)]
struct SignedPayload {
    version: i64,
    issued_at: i64,
    expires_at: i64,
    #[serde(default)]
    default_allow: bool,
    #[serde(default)]
    rules: Vec<Rule>,
}

fn bundle_path() -> Option<PathBuf> {
    std::env::var_os("LATTICE_POLICY_BUNDLE_FILE").map(PathBuf::from)
}

fn pubkey_path() -> Option<PathBuf> {
    std::env::var_os("LATTICE_POLICY_PUBKEY_FILE").map(PathBuf::from)
}

fn enforce() -> bool {
    !matches!(
        std::env::var("LATTICE_POLICY_BUNDLE_ENFORCE").as_deref(),
        Ok("false") | Ok("0")
    )
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    let value = value.trim();
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn load_signed_policy(path: &PathBuf) -> Option<PolicyFile> {
    let body = std::fs::read_to_string(path).ok()?;
    let envelope: SignedEnvelope = serde_json::from_str(&body).ok()?;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(envelope.payload.as_bytes())
        .ok()?;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(envelope.signature.as_bytes())
        .ok()?;
    let key_path = pubkey_path()?;
    let key_hex = std::fs::read_to_string(&key_path).ok()?;
    let key_bytes: [u8; 32] = decode_hex(&key_hex)?.try_into().ok()?;
    let key = VerifyingKey::from_bytes(&key_bytes).ok()?;
    let signature = Signature::from_slice(&signature).ok()?;
    key.verify_strict(&payload, &signature).ok()?;
    let hash = hex::encode(Sha256::digest(&payload));
    if hash != envelope.policy_hash.trim().to_ascii_lowercase() {
        warn!("signed file-transfer policy hash mismatch; failing closed");
        return None;
    }
    let payload: SignedPayload = serde_json::from_slice(&payload).ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    if payload.expires_at <= now || payload.issued_at > now + 5 || payload.version <= 0 {
        warn!(version=payload.version, "signed file-transfer policy expired/invalid; failing closed");
        return None;
    }
    Some(PolicyFile {
        default: payload.default_allow,
        rules: payload.rules,
        version: Some(payload.version),
    })
}

fn star() -> String {
    "*".to_owned()
}

fn matches(pattern: &str, value: &str) -> bool {
    pattern == "*" || pattern.eq_ignore_ascii_case(value)
}

fn policy_path() -> Option<PathBuf> {
    std::env::var_os("LATTICE_FILE_POLICY_FILE").map(PathBuf::from)
}

fn max_age_secs() -> Option<u64> {
    std::env::var("LATTICE_FILE_POLICY_MAX_AGE_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
}

fn load_policy() -> Option<PolicyFile> {
    if let Some(path) = bundle_path() {
        return load_signed_policy(&path);
    }
    let path = policy_path()?;
    if let (Some(max_age), Ok(metadata)) = (max_age_secs(), std::fs::metadata(&path)) {
        if let Ok(modified) = metadata.modified() {
            if let Ok(age) = modified.elapsed() {
                if age.as_secs() > max_age {
                    warn!(path=%path.display(), age_s=age.as_secs(), max_age, "SSH file-transfer policy is stale; failing closed");
                    return None;
                }
            }
        }
    }
    match std::fs::read_to_string(&path) {
        Ok(body) => match serde_json::from_str::<PolicyFile>(&body) {
            Ok(policy) => Some(policy),
            Err(error) => {
                warn!(path=%path.display(), %error, "invalid SSH file-transfer policy; failing closed");
                None
            }
        },
        Err(error) => {
            warn!(path=%path.display(), %error, "cannot read SSH file-transfer policy; failing closed");
            None
        }
    }
}

fn audit_path() -> Option<PathBuf> {
    std::env::var_os("LATTICE_FILE_POLICY_AUDIT_FILE").map(PathBuf::from)
}

fn audit_spool_path() -> Option<PathBuf> {
    std::env::var_os("LATTICE_POLICY_AUDIT_SPOOL").map(PathBuf::from)
}

fn audit(
    user: &str,
    target: &str,
    protocol: &str,
    direction: &str,
    allow: bool,
    reason: &str,
    policy_version: Option<i64>,
    bytes: Option<i64>,
    limit: Option<i64>,
) {
    let event_id = uuid::Uuid::new_v4().to_string();
    let line = serde_json::json!({
        "event_id": event_id,
        "policy_version": policy_version,
        "event": "file.transfer.authorize",
        "transport": "ssh",
        "user": user,
        "target": target,
        "protocol": protocol,
        "direction": direction,
        "allow": allow,
        "reason": reason,
        "unix_ms": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0),
    });
    if let Some(dir) = audit_spool_path() {
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(format!("{event_id}.json"));
        let tmp = dir.join(format!(".{event_id}.tmp"));
        if let Ok(body) = serde_json::to_vec(&line) {
            use std::io::Write as _;
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
            {
                let _ = file.write_all(&body);
                let _ = file.sync_all();
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    } else if let Some(path) = audit_path() {
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{line}");
        }
    }
    if allow {
        info!(user, target, protocol, direction, "SSH file transfer allowed");
    } else {
        warn!(user, target, protocol, direction, "SSH file transfer denied: {reason}");
    }
}

/// Returns true when the transfer is allowed. If the policy file is *not*
/// configured, behavior is unchanged (allow) for backward compatibility. Once
/// configured, missing/invalid policy is a deny.
pub(super) fn authorize(
    user: &str,
    target: Option<&str>,
    protocol: Protocol,
    direction: Direction,
) -> bool {
    let Some(target) = target else {
        audit(user, "", protocol.as_str(), direction.as_str(), false, "no selected target", None, None, None);
        return false;
    };
    let Some(policy) = load_policy() else {
        if policy_path().is_some() || bundle_path().is_some() {
            audit(user, target, protocol.as_str(), direction.as_str(), false, "policy unavailable", None, None, None);
            return false;
        }
        return true;
    };
    let mut allow = policy.default;
    for rule in &policy.rules {
        if matches(&rule.user, user)
            && matches(&rule.target, target)
            && (rule.protocol == "*" || rule.protocol.eq_ignore_ascii_case(protocol.as_str()))
            && (rule.direction == "*" || rule.direction.eq_ignore_ascii_case(direction.as_str()))
        {
            allow = rule.allow;
        }
    }
    let enforced = enforce();
    audit(
        user,
        target,
        protocol.as_str(),
        direction.as_str(),
        allow,
        if allow {
            "allowed"
        } else if enforced {
            "denied by policy"
        } else {
            "would-deny (observe)"
        },
        policy.version,
        None,
        None,
    );
    allow || !enforced
}

/// Maximum bytes for the matched rule, if one is configured.
pub(super) fn max_bytes_for(
    user: &str,
    target: Option<&str>,
    protocol: Protocol,
    direction: Direction,
) -> Option<i64> {
    let target = target?;
    let policy = load_policy()?;
    let mut out = None;
    for rule in &policy.rules {
        if matches(&rule.user, user)
            && matches(&rule.target, target)
            && (rule.protocol == "*" || rule.protocol.eq_ignore_ascii_case(protocol.as_str()))
            && (rule.direction == "*" || rule.direction.eq_ignore_ascii_case(direction.as_str()))
        {
            out = rule.max_bytes;
        }
    }
    out
}

/// Audit a size-limit denial with byte counters.
pub(super) fn audit_size(
    user: &str,
    target: &str,
    protocol: &str,
    direction: &str,
    bytes: i64,
    limit: i64,
) {
    audit(
        user,
        target,
        protocol,
        direction,
        false,
        "size_limit",
        None,
        Some(bytes),
        Some(limit),
    );
}

/// Classify an SSH exec command as a file transfer. Shell expressions that are
/// not the remote side of SCP/rsync are intentionally left to shell auditing.
pub(super) fn classify_exec(command: &str) -> Option<(Protocol, Direction)> {
    if is_scp_transfer(command) {
        let mut args = command.split_ascii_whitespace();
        let _ = args.next();
        for arg in args {
            let Some(flags) = arg.strip_prefix('-') else {
                break;
            };
            if flags == "-" {
                break;
            }
            if flags.contains('f') {
                return Some((Protocol::Scp, Direction::Download));
            }
            if flags.contains('t') {
                return Some((Protocol::Scp, Direction::Upload));
            }
        }
        return None;
    }

    if command.contains("--server") && is_inert_rsync_command(command) {
        let direction = if command.contains("--sender") {
            Direction::Download
        } else {
            Direction::Upload
        };
        return Some((Protocol::Rsync, direction));
    }
    None
}

/// rsync server-mode commands are emitted by rsync itself, not typed by users.
/// Keep the classifier conservative: no shell metacharacters.
fn is_inert_rsync_command(command: &str) -> bool {
    command.starts_with("rsync ")
        && !command.chars().any(|c| {
            matches!(c, ';' | '&' | '|' | '<' | '>' | '`' | '$' | '(' | ')' | '\n' | '\r')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_scp_server_modes() {
        assert_eq!(
            classify_exec("scp -t /tmp/upload"),
            Some((Protocol::Scp, Direction::Upload))
        );
        assert_eq!(
            classify_exec("scp -rpt '/tmp/dir with spaces'"),
            Some((Protocol::Scp, Direction::Upload))
        );
        assert_eq!(
            classify_exec("scp -f /tmp/download"),
            Some((Protocol::Scp, Direction::Download))
        );
        for shell in [
            "cat > /tmp/x",
            "scp -S /tmp/x a host:b",
            "scp -oProxyCommand=id a host:b",
            "scp -t /tmp; id",
        ] {
            assert_eq!(classify_exec(shell), None, "{shell}");
        }
    }

    #[test]
    fn classifies_rsync_server_modes() {
        assert_eq!(
            classify_exec("rsync --server --sender -logDtpre.iLsfxCIvu . /tmp"),
            Some((Protocol::Rsync, Direction::Download))
        );
        assert_eq!(
            classify_exec("rsync --server -logDtpre.iLsfxCIvu . /tmp"),
            Some((Protocol::Rsync, Direction::Upload))
        );
        assert_eq!(classify_exec("rsync --server . /tmp | sh"), None);
    }
}
