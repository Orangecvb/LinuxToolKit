//! Sans-I/O MTA protocol state machine decoupled from BLE, Wi-Fi, TLS, and disk I/O (`P8-T02-R03`).

use crate::error::{NearbyError, Result};
use crate::transfer::validate_safe_filename;
use crate::vendor::{MtaVendor, MtaVersion};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};

/// Maximum serialized size of a single control message frame (64 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

/// Maximum number of files permitted in a single MTA transfer request.
pub const MAX_FILES_PER_REQUEST: usize = 256;

/// Maximum replay-cache sequence entries tracked per session.
pub const MAX_SEEN_NONCES: usize = 256;

/// Transfer direction for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    /// Sending files from Linux host to remote phone.
    Send,
    /// Receiving files from remote phone onto Linux host.
    Receive,
}

/// Finite state of one MTA transfer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Initial inactive state.
    Idle,
    /// Scanning or advertising over BLE.
    Discovering,
    /// Exchanging BLE/GATT handshake parameters.
    Handshaking,
    /// Negotiating MTA protocol version and capabilities.
    NegotiatingVersion,
    /// Waiting for explicit user approval (no file transfer or disk writes permitted yet).
    AwaitingConfirmation,
    /// Actively streaming payload bytes.
    Transferring,
    /// Completed successfully (pending cleanup).
    Completed,
    /// Explicitly rejected by local or remote user.
    Rejected,
    /// Cancelled by local or remote user.
    Cancelled,
    /// Aborted due to timeout, protocol violation, or I/O error.
    Failed,
    /// Tearing down ephemeral network/BLE/temp resources.
    CleaningUp,
    /// All session resources released.
    Closed,
}

/// Metadata describing one file inside an MTA send request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDescriptor {
    /// Relative or base filename (validated before creating any local file).
    pub name: String,
    /// Declared byte length.
    pub size_bytes: u64,
    /// Optional MIME type hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Optional sender-supplied SHA-256 digest (not always provided by native phones).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Typed MTA control messages exchanged after connection setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    /// Protocol version & vendor capability exchange.
    VersionNegotiation {
        /// Monotonically increasing sequence number.
        seq: u64,
        /// Per-message anti-replay nonce.
        nonce: String,
        /// Sender/receiver supported protocol versions.
        supported_versions: Vec<MtaVersion>,
        /// Peer vendor ecosystem label.
        vendor: MtaVendor,
        /// Peer display name.
        display_name: String,
    },
    /// Selected version acknowledgement.
    VersionAck {
        /// Sequence number.
        seq: u64,
        /// Anti-replay nonce.
        nonce: String,
        /// Negotiated version.
        selected: MtaVersion,
    },
    /// Transfer request declaring file list and sizes (requires confirmation).
    SendRequest {
        /// Sequence number.
        seq: u64,
        /// Anti-replay nonce.
        nonce: String,
        /// Opaque task ID (never the sole authorization factor!).
        task_id: String,
        /// Files offered for transfer.
        files: Vec<FileDescriptor>,
    },
    /// User confirmation or rejection decision.
    Confirmation {
        /// Sequence number.
        seq: u64,
        /// Anti-replay nonce.
        nonce: String,
        /// Task identifier being confirmed/rejected.
        task_id: String,
        /// `true` to accept and begin transfer, `false` to reject.
        accepted: bool,
    },
    /// Progress heartbeat reported during transfer.
    Progress {
        /// Sequence number.
        seq: u64,
        /// Anti-replay nonce.
        nonce: String,
        /// Bytes transferred so far.
        bytes_transferred: u64,
        /// Total bytes expected.
        total_bytes: u64,
    },
    /// Completion notification.
    Complete {
        /// Sequence number.
        seq: u64,
        /// Anti-replay nonce.
        nonce: String,
        /// Task identifier.
        task_id: String,
        /// Verified SHA-256 digests when computed.
        #[serde(default)]
        digests: Vec<String>,
    },
    /// Explicit cancellation signal.
    Cancel {
        /// Sequence number.
        seq: u64,
        /// Anti-replay nonce.
        nonce: String,
        /// Reason text (redacted).
        reason: String,
    },
}

impl ControlMessage {
    /// Returns the sequence number and replay nonce carried by this control message.
    pub fn envelope(&self) -> (u64, &str) {
        match self {
            Self::VersionNegotiation { seq, nonce, .. }
            | Self::VersionAck { seq, nonce, .. }
            | Self::SendRequest { seq, nonce, .. }
            | Self::Confirmation { seq, nonce, .. }
            | Self::Progress { seq, nonce, .. }
            | Self::Complete { seq, nonce, .. }
            | Self::Cancel { seq, nonce, .. } => (*seq, nonce.as_str()),
        }
    }

    /// Parses and size-guards a UTF-8 JSON control frame.
    pub fn decode_bounded(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(NearbyError::Protocol(format!(
                "control frame length {} out of bounds (1..={MAX_CONTROL_FRAME_BYTES})",
                bytes.len()
            )));
        }
        serde_json::from_slice(bytes)
            .map_err(|err| NearbyError::Protocol(format!("malformed control frame: {err}")))
    }

    /// Encodes this control message while enforcing the frame size limit.
    pub fn encode_bounded(&self) -> Result<Vec<u8>> {
        let out = serde_json::to_vec(self)
            .map_err(|err| NearbyError::Protocol(format!("control encode failed: {err}")))?;
        if out.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(NearbyError::Protocol(format!(
                "encoded control frame exceeds {MAX_CONTROL_FRAME_BYTES} bytes"
            )));
        }
        Ok(out)
    }
}

/// Side-effect-free commands emitted by [`SessionMachine`] for I/O layers to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineAction {
    /// No external action required.
    None,
    /// Prompt the user via tray/notification/UI before accepting any data.
    RequestUserConfirmation {
        /// Task identifier.
        task_id: String,
        /// Declared files.
        files: Vec<FileDescriptor>,
    },
    /// Proceed with streaming transfer (only after explicit approval).
    BeginTransfer {
        /// Negotiated MTA version.
        version: MtaVersion,
        /// Task identifier.
        task_id: String,
    },
    /// Abort transfer and release all ephemeral network, BLE, and temp-file resources.
    Cleanup {
        /// Terminal state reason.
        reason: String,
    },
}

/// Pure Sans-I/O state machine enforcing strict MTA transition order, bounds, and replay checks.
#[derive(Debug, Clone)]
pub struct SessionMachine {
    /// Local session identifier.
    pub session_id: String,
    /// Direction of transfer.
    pub direction: TransferDirection,
    /// Current state.
    pub state: SessionState,
    /// Remote vendor ecosystem.
    pub peer_vendor: Option<MtaVendor>,
    /// Negotiated MTA version.
    pub negotiated_version: Option<MtaVersion>,
    /// Active task identifier.
    pub active_task_id: Option<String>,
    /// Files approved/offered for the active task.
    pub files: Vec<FileDescriptor>,
    /// Total declared bytes across `files`.
    pub total_bytes: u64,
    /// Last accepted peer sequence number.
    last_seq: u64,
    /// Bounded FIFO replay-detection nonce cache (paired with monotonic `last_seq`).
    seen_nonces: BTreeSet<String>,
    /// Eviction order for `seen_nonces`.
    nonce_order: VecDeque<String>,
    /// Local supported versions ordered by preference.
    supported_versions: Vec<MtaVersion>,
    /// Maximum allowed total transfer size in bytes.
    max_total_bytes: u64,
}

impl SessionMachine {
    /// Creates a new idle state machine with explicit transfer quota.
    pub fn new(
        session_id: impl Into<String>,
        direction: TransferDirection,
        max_total_bytes: u64,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            direction,
            state: SessionState::Idle,
            peer_vendor: None,
            negotiated_version: None,
            active_task_id: None,
            files: Vec::new(),
            total_bytes: 0,
            last_seq: 0,
            seen_nonces: BTreeSet::new(),
            nonce_order: VecDeque::new(),
            supported_versions: vec![MtaVersion::V2, MtaVersion::V1],
            max_total_bytes,
        }
    }

    /// Transitions `Idle -> Discovering`.
    pub fn begin_discovery(&mut self) -> Result<()> {
        self.expect_state(&[SessionState::Idle], "begin_discovery")?;
        self.state = SessionState::Discovering;
        Ok(())
    }

    /// Transitions `Discovering -> Handshaking`.
    pub fn begin_handshake(&mut self) -> Result<()> {
        self.expect_state(&[SessionState::Discovering], "begin_handshake")?;
        self.state = SessionState::Handshaking;
        Ok(())
    }

    /// Transitions `Handshaking -> NegotiatingVersion`.
    pub fn begin_version_negotiation(&mut self) -> Result<()> {
        self.expect_state(&[SessionState::Handshaking], "begin_version_negotiation")?;
        self.state = SessionState::NegotiatingVersion;
        Ok(())
    }

    /// Processes an incoming control message with replay, sequence, and state-transition checks.
    pub fn on_message(&mut self, msg: ControlMessage) -> Result<MachineAction> {
        let (seq, nonce) = msg.envelope();
        self.check_anti_replay(seq, nonce)?;

        match msg {
            ControlMessage::Cancel { reason, .. } => {
                if matches!(
                    self.state,
                    SessionState::Idle
                        | SessionState::Completed
                        | SessionState::Rejected
                        | SessionState::Cancelled
                        | SessionState::Failed
                        | SessionState::CleaningUp
                        | SessionState::Closed
                ) {
                    return Ok(MachineAction::None);
                }
                self.state = SessionState::Cancelled;
                Ok(MachineAction::Cleanup { reason })
            }
            ControlMessage::VersionNegotiation {
                supported_versions,
                vendor,
                ..
            } => {
                self.expect_state(
                    &[SessionState::Handshaking, SessionState::NegotiatingVersion],
                    "VersionNegotiation",
                )?;
                let selected = self
                    .supported_versions
                    .iter()
                    .copied()
                    .find(|v| supported_versions.contains(v))
                    .ok_or_else(|| {
                        NearbyError::Protocol("no mutually supported MTA protocol version".into())
                    })?;
                self.peer_vendor = Some(vendor);
                self.negotiated_version = Some(selected);
                self.state = SessionState::NegotiatingVersion;
                Ok(MachineAction::None)
            }
            ControlMessage::VersionAck { selected, .. } => {
                self.expect_state(&[SessionState::NegotiatingVersion], "VersionAck")?;
                let Some(current) = self.negotiated_version else {
                    return Err(NearbyError::Protocol(
                        "VersionAck received before VersionNegotiation".into(),
                    ));
                };
                if selected != current {
                    return Err(NearbyError::Protocol(
                        "peer attempted to change or downgrade negotiated MTA version".into(),
                    ));
                }
                Ok(MachineAction::None)
            }
            ControlMessage::SendRequest { task_id, files, .. } => {
                self.expect_state(&[SessionState::NegotiatingVersion], "SendRequest")?;
                if self.negotiated_version.is_none() {
                    return Err(NearbyError::Protocol(
                        "cannot accept SendRequest before version negotiation completes".into(),
                    ));
                }
                if task_id.is_empty() || task_id.len() > 128 {
                    return Err(NearbyError::Protocol("invalid task_id".into()));
                }
                if files.is_empty() || files.len() > MAX_FILES_PER_REQUEST {
                    return Err(NearbyError::Protocol(format!(
                        "file count {} out of bounds (1..={MAX_FILES_PER_REQUEST})",
                        files.len()
                    )));
                }
                let mut total = 0u64;
                for f in &files {
                    validate_safe_filename(&f.name)?;
                    total = total.checked_add(f.size_bytes).ok_or_else(|| {
                        NearbyError::FileSafety("total transfer size overflow".into())
                    })?;
                }
                if total > self.max_total_bytes {
                    return Err(NearbyError::FileSafety(format!(
                        "transfer size {total} exceeds configured quota {}",
                        self.max_total_bytes
                    )));
                }
                self.active_task_id = Some(task_id.clone());
                self.files = files.clone();
                self.total_bytes = total;
                self.state = SessionState::AwaitingConfirmation;
                Ok(MachineAction::RequestUserConfirmation { task_id, files })
            }
            ControlMessage::Confirmation {
                task_id, accepted, ..
            } => {
                self.expect_state(&[SessionState::AwaitingConfirmation], "Confirmation")?;
                if self.active_task_id.as_deref() != Some(&task_id) {
                    return Err(NearbyError::Protocol(
                        "confirmation task_id mismatch".into(),
                    ));
                }
                if !accepted {
                    self.state = SessionState::Rejected;
                    return Ok(MachineAction::Cleanup {
                        reason: "rejected by user".into(),
                    });
                }
                let version = self.negotiated_version.ok_or_else(|| {
                    NearbyError::Protocol("missing negotiated version on accept".into())
                })?;
                self.state = SessionState::Transferring;
                Ok(MachineAction::BeginTransfer { version, task_id })
            }
            ControlMessage::Progress {
                bytes_transferred,
                total_bytes,
                ..
            } => {
                self.expect_state(&[SessionState::Transferring], "Progress")?;
                if total_bytes != self.total_bytes || bytes_transferred > total_bytes {
                    return Err(NearbyError::Protocol(
                        "progress frame exceeds declared transfer size".into(),
                    ));
                }
                Ok(MachineAction::None)
            }
            ControlMessage::Complete { task_id, .. } => {
                self.expect_state(&[SessionState::Transferring], "Complete")?;
                if self.active_task_id.as_deref() != Some(&task_id) {
                    return Err(NearbyError::Protocol("complete task_id mismatch".into()));
                }
                self.state = SessionState::Completed;
                Ok(MachineAction::Cleanup {
                    reason: "transfer completed".into(),
                })
            }
        }
    }

    /// Transitions any non-closed state into `Failed` and requests cleanup.
    pub fn fail(&mut self, reason: impl Into<String>) -> MachineAction {
        if self.state != SessionState::Closed {
            self.state = SessionState::Failed;
        }
        MachineAction::Cleanup {
            reason: reason.into(),
        }
    }

    /// Transitions terminal state to `CleaningUp` and then `Closed`.
    pub fn mark_cleaning_up(&mut self) {
        self.state = SessionState::CleaningUp;
    }

    /// Marks all ephemeral resources released.
    pub fn mark_closed(&mut self) {
        self.state = SessionState::Closed;
    }

    fn expect_state(&self, allowed: &[SessionState], action: &str) -> Result<()> {
        if allowed.contains(&self.state) {
            Ok(())
        } else {
            Err(NearbyError::Protocol(format!(
                "invalid state {:?} for {action}",
                self.state
            )))
        }
    }

    fn check_anti_replay(&mut self, seq: u64, nonce: &str) -> Result<()> {
        if seq == 0 || seq <= self.last_seq {
            return Err(NearbyError::Security(format!(
                "out-of-order or replayed sequence number {seq} (last={})",
                self.last_seq
            )));
        }
        if nonce.is_empty() || nonce.len() > 128 {
            return Err(NearbyError::Protocol("invalid replay nonce".into()));
        }
        if self.seen_nonces.contains(nonce) {
            return Err(NearbyError::Security("replayed message nonce".into()));
        }
        if self.seen_nonces.len() >= MAX_SEEN_NONCES {
            if let Some(evicted) = self.nonce_order.pop_front() {
                self.seen_nonces.remove(&evicted);
            }
        }
        self.last_seq = seq;
        let owned = nonce.to_string();
        self.nonce_order.push_back(owned.clone());
        self.seen_nonces.insert(owned);
        Ok(())
    }
}

/// Wire-level MTA WebSocket text frame (`<type>:<id>:<name>[?<json>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    /// Frame category (e.g. `action`, `request`, `response`).
    pub kind: String,
    /// Numeric frame correlation ID.
    pub id: u32,
    /// Action/message name (e.g. `status`, `versionNegotiation`, `sendRequest`).
    pub name: String,
    /// Optional JSON object payload.
    pub payload: Option<serde_json::Value>,
}

impl WireFrame {
    /// Encodes this frame into MTA text format with size guarding.
    pub fn encode_text(&self) -> Result<String> {
        let mut out = format!("{}:{}:{}", self.kind, self.id, self.name);
        if let Some(ref payload) = self.payload {
            let json = serde_json::to_string(payload)
                .map_err(|err| NearbyError::Protocol(format!("wire JSON encode failed: {err}")))?;
            out.push('?');
            out.push_str(&json);
        }
        if out.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(NearbyError::Protocol(
                "encoded wire frame exceeds maximum allowed size".into(),
            ));
        }
        Ok(out)
    }

    /// Parses an untrusted MTA text frame with strict length and token validation.
    pub fn decode_text(text: &str) -> Result<Self> {
        if text.is_empty() || text.len() > MAX_CONTROL_FRAME_BYTES {
            return Err(NearbyError::Protocol(
                "wire frame length out of bounds".into(),
            ));
        }
        let (header, json_part) = match text.split_once('?') {
            Some((h, j)) => (h, Some(j)),
            None => (text, None),
        };
        let mut parts = header.splitn(3, ':');
        let kind = parts
            .next()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .ok_or_else(|| NearbyError::Protocol("invalid wire frame kind".into()))?;
        let id_str = parts
            .next()
            .ok_or_else(|| NearbyError::Protocol("missing wire frame id".into()))?;
        let id = id_str
            .parse::<u32>()
            .map_err(|_| NearbyError::Protocol("invalid wire frame numeric id".into()))?;
        let name = parts
            .next()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .ok_or_else(|| NearbyError::Protocol("invalid wire frame name".into()))?;
        let payload = match json_part {
            Some(j) if !j.is_empty() => Some(
                serde_json::from_str::<serde_json::Value>(j)
                    .map_err(|err| NearbyError::Protocol(format!("malformed wire JSON: {err}")))?,
            ),
            _ => None,
        };
        Ok(Self {
            kind: kind.to_string(),
            id,
            name: name.to_string(),
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_order_confirmation_and_replay_guards() -> Result<()> {
        let mut sm = SessionMachine::new("s1", TransferDirection::Receive, 1024 * 1024);
        sm.begin_discovery()?;
        sm.begin_handshake()?;

        // Reject SendRequest before version negotiation.
        let premature = ControlMessage::SendRequest {
            seq: 1,
            nonce: "n1".into(),
            task_id: "t1".into(),
            files: vec![FileDescriptor {
                name: "photo.jpg".into(),
                size_bytes: 100,
                mime_type: None,
                sha256: None,
            }],
        };
        assert!(sm.on_message(premature).is_err());

        // Multi-vendor version negotiation (OPPO peer!).
        sm.on_message(ControlMessage::VersionNegotiation {
            seq: 2,
            nonce: "n2".into(),
            supported_versions: vec![MtaVersion::V2, MtaVersion::V1],
            vendor: MtaVendor::Oppo,
            display_name: "OPPO Find X8".into(),
        })?;
        assert_eq!(sm.peer_vendor, Some(MtaVendor::Oppo));
        assert_eq!(sm.negotiated_version, Some(MtaVersion::V2));

        // Replayed nonce rejected.
        assert!(sm
            .on_message(ControlMessage::VersionAck {
                seq: 3,
                nonce: "n2".into(),
                selected: MtaVersion::V2,
            })
            .is_err());

        // SendRequest moves to AwaitingConfirmation (never Transferring directly).
        let req_action = sm.on_message(ControlMessage::SendRequest {
            seq: 4,
            nonce: "n4".into(),
            task_id: "t4".into(),
            files: vec![FileDescriptor {
                name: "资料.pdf".into(),
                size_bytes: 512,
                mime_type: Some("application/pdf".into()),
                sha256: None,
            }],
        })?;
        assert!(matches!(
            req_action,
            MachineAction::RequestUserConfirmation { .. }
        ));
        assert_eq!(sm.state, SessionState::AwaitingConfirmation);

        // Explicit confirm moves to Transferring.
        let confirm = sm.on_message(ControlMessage::Confirmation {
            seq: 5,
            nonce: "n5".into(),
            task_id: "t4".into(),
            accepted: true,
        })?;
        assert!(matches!(confirm, MachineAction::BeginTransfer { .. }));
        assert_eq!(sm.state, SessionState::Transferring);

        let done = sm.on_message(ControlMessage::Complete {
            seq: 6,
            nonce: "n6".into(),
            task_id: "t4".into(),
            digests: vec![],
        })?;
        assert!(matches!(done, MachineAction::Cleanup { .. }));
        assert_eq!(sm.state, SessionState::Completed);

        // Cancel in terminal state does not clobber Completed.
        sm.on_message(ControlMessage::Cancel {
            seq: 7,
            nonce: "n7".into(),
            reason: "late cancel".into(),
        })?;
        assert_eq!(sm.state, SessionState::Completed);
        Ok(())
    }

    #[test]
    fn allows_long_progress_stream_without_nonce_cap_dos_and_rejects_downgrade() -> Result<()> {
        let mut sm = SessionMachine::new("s2", TransferDirection::Receive, 1024 * 1024);
        sm.begin_discovery()?;
        sm.begin_handshake()?;
        sm.on_message(ControlMessage::VersionNegotiation {
            seq: 1,
            nonce: "n1".into(),
            supported_versions: vec![MtaVersion::V2, MtaVersion::V1],
            vendor: MtaVendor::Vivo,
            display_name: "vivo X100s".into(),
        })?;
        assert!(sm
            .on_message(ControlMessage::VersionAck {
                seq: 2,
                nonce: "n2".into(),
                selected: MtaVersion::V1,
            })
            .is_err());
        assert!(sm
            .on_message(ControlMessage::SendRequest {
                seq: 3,
                nonce: "n3".into(),
                task_id: "t3".into(),
                files: vec![FileDescriptor {
                    name: "../evil".into(),
                    size_bytes: 10,
                    mime_type: None,
                    sha256: None,
                }],
            })
            .is_err());
        sm.on_message(ControlMessage::SendRequest {
            seq: 4,
            nonce: "n4".into(),
            task_id: "t4".into(),
            files: vec![FileDescriptor {
                name: "big.bin".into(),
                size_bytes: 1000,
                mime_type: None,
                sha256: None,
            }],
        })?;
        sm.on_message(ControlMessage::Confirmation {
            seq: 5,
            nonce: "n5".into(),
            task_id: "t4".into(),
            accepted: true,
        })?;
        for i in 1u64..=300 {
            sm.on_message(ControlMessage::Progress {
                seq: 5 + i,
                nonce: format!("p{i}"),
                bytes_transferred: i,
                total_bytes: 1000,
            })?;
        }

        let wf = WireFrame {
            kind: "action".into(),
            id: 42,
            name: "status".into(),
            payload: Some(serde_json::json!({"taskId": "t4", "type": 1})),
        };
        let encoded = wf.encode_text()?;
        assert_eq!(WireFrame::decode_text(&encoded)?, wf);
        assert!(WireFrame::decode_text("bad-frame").is_err());
        Ok(())
    }
}
