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

use serde::Deserialize;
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
    fn as_str(self) -> &'static str {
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
    fn as_str(self) -> &'static str {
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

fn audit(user: &str, target: &str, protocol: &str, direction: &str, allow: bool, reason: &str) {
    let line = serde_json::json!({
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
    if let Some(path) = audit_path() {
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
        audit(user, "", protocol.as_str(), direction.as_str(), false, "no selected target");
        return false;
    };
    let Some(policy) = load_policy() else {
        if policy_path().is_some() {
            audit(user, target, protocol.as_str(), direction.as_str(), false, "policy unavailable");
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
    audit(
        user,
        target,
        protocol.as_str(),
        direction.as_str(),
        allow,
        if allow { "allowed" } else { "denied by policy" },
    );
    allow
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
