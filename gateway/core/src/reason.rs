//! Why the MX answered what it answered: one stable code per decision, chosen where the decision is made, never read back
//! from a reply's text or an HTTP status alone. The codes are the operator contract of the MX's records (`MX_SESSION`,
//! `MX_MESSAGE`, `MX_HOST`), so a code is never renamed; a new decision gets a new one.
//!
//! Only codes of decisions the server makes today are here. The permanent refusals the server may write are listed in
//! [`PERMANENT`]: any other 5xx is a defect.

/// Where in a session a reply was decided or the session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Stage {
    /// Before and with the greeting.
    Connect,
    /// A command other than the ones below: EHLO, HELO, RSET, NOOP, VRFY, QUIT, an unknown or malformed one.
    Command,
    Tls,
    Mail,
    Rcpt,
    /// The DATA command, up to its 354.
    Data,
    /// The message's bytes, up to its end.
    Body,
    /// After the end of the message: its checks, storage and record, and the reply.
    Eod,
}
impl Stage {
    pub const ALL: [Stage; 8] = [
        Self::Connect,
        Self::Command,
        Self::Tls,
        Self::Mail,
        Self::Rcpt,
        Self::Data,
        Self::Body,
        Self::Eod,
    ];
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Command => "command",
            Self::Tls => "tls",
            Self::Mail => "mail",
            Self::Rcpt => "rcpt",
            Self::Data => "data",
            Self::Body => "body",
            Self::Eod => "eod",
        }
    }
}

macro_rules! reasons {
    ($($(#[$doc:meta])* $name:ident = $code:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Reason {
            $($(#[$doc])* $name,)*
        }
        impl Reason {
            /// Every code.
            pub const ALL: &[Reason] = &[$(Reason::$name,)*];
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Reason::$name => $code,)*
                }
            }
        }
    };
}

reasons! {
    // What a session normally answers.
    Ok = "ok",
    Accepted = "accepted",
    Quit = "quit",
    Reset = "reset",
    /// EHLO or HELO again on the same connection.
    Rehello = "rehello",
    Vrfy = "vrfy",

    // 421, and closes without a reply.
    /// The server isn't ready: a dependency has failed for half a minute.
    OutOfService = "out_of_service",
    Draining = "draining",
    /// An operator drained this server (a lever): it takes no new connection or transaction.
    LeverDrain = "lever_drain",
    /// An operator capped the new connections of the sender's network (a lever).
    LeverNetwork = "lever_network",
    ConnGlobal = "conn_global",
    ConnIp = "conn_ip",
    ConnNet = "conn_net",
    /// Admission refused a connection without any of its limits being full.
    AdmissionFault = "admission_fault",
    MessageLimit = "message_limit",
    UnknownLimit = "unknown_limit",
    CommandLimit = "command_limit",
    ErrorLimit = "error_limit",
    /// The session's steps were taken out of turn.
    CoreState = "core_state",
    TimeoutFirst = "timeout_first",
    TimeoutCommand = "timeout_command",
    TimeoutSession = "timeout_session",
    TimeoutDataIdle = "timeout_data_idle",
    TimeoutDataTotal = "timeout_data_total",
    PeerEof = "peer_eof",
    SocketSetup = "socket_setup",
    SocketRead = "socket_read",
    SocketWrite = "socket_write",
    SocketWriteTimeout = "socket_write_timeout",
    TlsHandshakeTimeout = "tls_handshake_timeout",
    TlsHandshakeError = "tls_handshake_error",
    DrainCutoff = "drain_cutoff",
    TaskPanic = "task_panic",
    TaskCancelled = "task_cancelled",
    /// A close only: so many refusals were being written already that this connection was closed without one.
    RefusalQueueFull = "refusal_queue_full",

    // The permanent refusals: see PERMANENT.
    LineLong = "line_long",
    LineDiscardLimit = "line_discard_limit",
    LineEnding = "line_ending",
    SyntaxControl = "syntax_control",
    SyntaxVerb = "syntax_verb",
    SyntaxHelo = "syntax_helo",
    SyntaxArgs = "syntax_args",
    SyntaxMail = "syntax_mail",
    SyntaxRcpt = "syntax_rcpt",
    UnsupportedCommand = "unsupported_command",
    NeedHelo = "need_helo",
    NestedMail = "nested_mail",
    NeedMail = "need_mail",
    NeedRcpt = "need_rcpt",
    SenderInvalid = "sender_invalid",
    RcptInvalid = "rcpt_invalid",
    MailParam = "mail_param",
    RcptParam = "rcpt_param",
    SizeDeclared = "size_declared",
    SizeBody = "size_body",
    SizeExcessClose = "size_excess_close",
    /// A recipient the API can't record, refused without asking it.
    RcptUnrecordable = "rcpt_unrecordable",
    Unclaimed = "unclaimed",
    OfficialVirus = "official_virus",
    BuiltinSpam = "builtin_spam",
    BuiltinVirus = "builtin_virus",
    BuiltinNonrole = "builtin_nonrole",
    BuiltinMixed = "builtin_mixed",

    // Temporary refusals.
    RcptLimit = "rcpt_limit",
    /// An operator deferred mail for the recipient's domain (a lever).
    LeverDomain = "lever_domain",
    TlsNotOffered = "tls_not_offered",
    TlsAlreadyActive = "tls_already_active",
    /// No place for a handshake within its wait, at its address, in its network or at all: answered 454 before the 220,
    /// and the session goes on without TLS.
    TlsWaitIp = "tls_wait_ip",
    TlsWaitNet = "tls_wait_net",
    TlsWaitGlobal = "tls_wait_global",
    LookupSlotIp = "lookup_slot_ip",
    LookupSlotNet = "lookup_slot_net",
    LookupSlotGlobal = "lookup_slot_global",
    UploadIp = "upload_ip",
    IdGeneration = "id_generation",
    SpoolOpen = "spool_open",
    SpoolWrite = "spool_write",
    SpoolFinish = "spool_finish",
    SpoolBytesGlobal = "spool_bytes_global",
    SpoolBytesNet = "spool_bytes_net",
    /// No room for one more message in the memory budget for mail that is arriving, or in its network's share of it.
    ArrivingBytesGlobal = "arriving_bytes_global",
    ArrivingBytesNet = "arriving_bytes_net",
    CheckSlotIp = "check_slot_ip",
    CheckSlotNet = "check_slot_net",
    CheckSlotGlobal = "check_slot_global",
    RspamdConnect = "rspamd_connect",
    RspamdStall = "rspamd_stall",
    RspamdHttp = "rspamd_http",
    RspamdProtocol = "rspamd_protocol",
    ClamdConnect = "clamd_connect",
    ClamdStall = "clamd_stall",
    ClamdProtocol = "clamd_protocol",
    /// The server is stopping, and the message couldn't be checked, stored and recorded before its drain ends.
    DrainBudget = "drain_budget",

    // How a session without a message body is counted when it wasn't refused at all.
    NoTransaction = "no_transaction",

    // Causes of a check's result; not refusals by themselves.
    /// The authentication half of the checks was cut off.
    ChecksDeadline = "checks_deadline",
    /// The scanning half was.
    ScanDeadline = "scan_deadline",
    AuthRead = "auth_read",
    /// SPF ran out of its own time.
    SpfDeadline = "spf_deadline",
    /// The matching signatures ran out of their time.
    DkimDeadline = "dkim_deadline",
    /// The DMARC policy, or a signature it still needed, ran out of the verification's time.
    DmarcDeadline = "dmarc_deadline",
    /// A DNS error answered in time.
    DnsError = "dns_error",
    /// A key wasn't answered within its own wait.
    DnsTimeout = "dns_timeout",
    /// The message waited for its address's part of the signature budget, its network's, or the whole budget.
    AuthBytesIp = "auth_bytes_ip",
    AuthBytesNet = "auth_bytes_net",
    AuthBytesGlobal = "auth_bytes_global",
    /// A signature's verification failed in its own work, which says nothing about the signature.
    DkimWorker = "dkim_worker",
    RspamdSkipped = "rspamd_skipped",
    RspamdError = "rspamd_error",
    RspamdOversize = "rspamd_oversize",
    RspamdUnreadable = "rspamd_unreadable",
    RspamdSoftReject = "rspamd_soft_reject",
    RspamdAction = "rspamd_action",
    ClamdIncomplete = "clamd_incomplete",
    ClamdLimit = "clamd_limit",
    ClamdUnofficial = "clamd_unofficial",

    // The object store and the API.
    StoreExists = "store_exists",
    StoreDenied = "store_denied",
    StoreThrottled = "store_throttled",
    StoreRefused = "store_refused",
    StoreServerError = "store_server_error",
    StoreTransport = "store_transport",
    StoreTimeout = "store_timeout",
    StoreUnknown = "store_unknown",
    /// The API couldn't check the stored object, or its region doesn't receive mail.
    ObjectUnavailable = "object_unavailable",
    RegionUnavailable = "region_unavailable",
    CommitEncode = "commit_encode",
    CommitZero = "commit_zero",
    LookupTimeout = "lookup_timeout",
    LookupTransport = "lookup_transport",
    LookupDenied = "lookup_denied",
    LookupThrottled = "lookup_throttled",
    LookupBadRequest = "lookup_bad_request",
    LookupBadResponse = "lookup_bad_response",
    LookupServerError = "lookup_server_error",
    DropsTimeout = "drops_timeout",
    DropsTransport = "drops_transport",
    DropsDenied = "drops_denied",
    DropsThrottled = "drops_throttled",
    DropsBadRequest = "drops_bad_request",
    DropsBadResponse = "drops_bad_response",
    DropsServerError = "drops_server_error",
    CommitTimeout = "commit_timeout",
    CommitTransport = "commit_transport",
    CommitDenied = "commit_denied",
    CommitThrottled = "commit_throttled",
    CommitBadRequest = "commit_bad_request",
    CommitBadResponse = "commit_bad_response",
    CommitServerError = "commit_server_error",
    /// The API answered that the try's deadline had passed or couldn't be met: nothing was written.
    CommitDeadline = "commit_deadline",
    /// The API answered that it doesn't know whether the try was recorded (its connection to the database was lost at
    /// COMMIT and the outcome couldn't be asked in time).
    CommitUnknown = "commit_unknown",
    // Why a pull of the levers' rules wasn't applied: the rules in force stay until they expire.
    ConfigPending = "config_pending",
    ConfigTimeout = "config_timeout",
    ConfigTransport = "config_transport",
    ConfigDenied = "config_denied",
    ConfigThrottled = "config_throttled",
    ConfigBadRequest = "config_bad_request",
    ConfigBadResponse = "config_bad_response",
    ConfigServerError = "config_server_error",
    /// The answer wasn't signed for this very request.
    ConfigSignature = "config_signature",
    /// Signed, but for another request or another slot.
    ConfigMismatch = "config_mismatch",
    /// Older than the rules in force.
    ConfigVersionOld = "config_version_old",

    // The recording probe's state (MX_HOST probe_state, the health endpoint): ok, or why it didn't record. A store
    // write's cause is the store's own code above; these are the rest.
    /// The stored object isn't the one the probe's request describes.
    ObjectMismatch = "object_mismatch",
    /// The API's write of the probe failed in the database.
    DbWriteFailed = "db_write_failed",
    ProbeTimeout = "probe_timeout",
    ProbeTransport = "probe_transport",
    ProbeDenied = "probe_denied",
    ProbeThrottled = "probe_throttled",
    ProbeBadRequest = "probe_bad_request",
    ProbeBadResponse = "probe_bad_response",
    ProbeServerError = "probe_server_error",
    /// No random key could be made for the probe's object.
    ProbeKey = "probe_key",
    /// The probe ended more than a second past its own limit: it tells nothing.
    ProbeLate = "probe_late",
    /// The probe as a whole ran out of its time.
    ProbeCutOff = "probe_cut_off",

    // Why a dependency turned working or not (MX_DEPENDENCY).
    ProbeOk = "probe_ok",
    ProbeFailed = "probe_failed",
    CallOk = "call_ok",
    CallsFailed = "calls_failed",
    /// No evidence about recording for half a minute while it is probed.
    NoEvidence = "no_evidence",
    /// No answer when the server started.
    NotAnswered = "not_answered",
}

impl Reason {
    /// An outcome that is no refusal or deferral.
    pub const fn normal(self) -> bool {
        matches!(
            self,
            Self::Ok | Self::Accepted | Self::Quit | Self::Reset | Self::Rehello | Self::Vrfy
        )
    }
}

/// The only permanent refusals the server may write, as stage, reply code and reason. Any other 5xx is a defect.
pub const PERMANENT: &[(Stage, u16, Reason)] = {
    use Reason::*;
    use Stage::*;
    &[
        (Command, 500, LineLong),
        (Command, 500, LineDiscardLimit),
        (Command, 500, LineEnding),
        (Command, 500, SyntaxControl),
        (Command, 500, SyntaxVerb),
        (Command, 500, SyntaxHelo),
        (Command, 500, SyntaxArgs),
        (Mail, 500, SyntaxMail),
        (Rcpt, 500, SyntaxRcpt),
        (Command, 502, UnsupportedCommand),
        (Mail, 503, NeedHelo),
        (Mail, 503, NestedMail),
        (Rcpt, 503, NeedMail),
        (Data, 503, NeedRcpt),
        (Mail, 553, SenderInvalid),
        (Rcpt, 553, RcptInvalid),
        (Mail, 555, MailParam),
        (Rcpt, 555, RcptParam),
        (Mail, 552, SizeDeclared),
        (Body, 552, SizeBody),
        (Body, 552, SizeExcessClose),
        (Rcpt, 550, RcptUnrecordable),
        (Rcpt, 550, Unclaimed),
        (Eod, 550, OfficialVirus),
        (Eod, 550, BuiltinSpam),
        (Eod, 550, BuiltinVirus),
        (Eod, 550, BuiltinNonrole),
        (Eod, 550, BuiltinMixed),
    ]
};

/// One reply the session decided on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub stage: Stage,
    pub code: u16,
    pub reason: Reason,
}
impl Answer {
    /// The answer whose reply is `text`, which starts with its three-digit code.
    pub fn of(stage: Stage, reason: Reason, text: &[u8]) -> Self {
        let digits = text.get(..3).and_then(|d| str::from_utf8(d).ok());
        Self {
            stage,
            code: digits.and_then(|d| d.parse().ok()).unwrap_or(0),
            reason,
        }
    }
    /// Whether it may be written: a permanent refusal only from the allowlist, and every refusal or deferral with a
    /// reason that says why.
    pub fn allowed(&self) -> bool {
        match self.code {
            200..400 => true,
            400..500 => !self.reason.normal(),
            500..600 => PERMANENT.contains(&(self.stage, self.code, self.reason)),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_code_is_distinct_and_snake_case() {
        let mut seen = HashSet::new();
        for reason in Reason::ALL {
            let code = reason.as_str();
            assert!(seen.insert(code), "{code}");
            let snake = code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            assert!(
                snake && !code.starts_with('_') && !code.ends_with('_'),
                "{code}"
            );
        }
    }
    /// The allowlist of the operator contract, as it is written there.
    #[test]
    fn the_permanent_refusals_are_the_contracts() {
        let contract = "command/500:line_long,line_discard_limit,line_ending,syntax_control,syntax_verb,syntax_helo,\
            syntax_args;mail/500:syntax_mail;rcpt/500:syntax_rcpt;command/502:unsupported_command;mail/503:need_helo,\
            nested_mail;rcpt/503:need_mail;data/503:need_rcpt;mail/553:sender_invalid;rcpt/553:rcpt_invalid;\
            mail/555:mail_param;rcpt/555:rcpt_param;mail/552:size_declared;body/552:size_body,size_excess_close;\
            rcpt/550:rcpt_unrecordable,unclaimed;eod/550:official_virus,builtin_spam,builtin_virus,builtin_nonrole,\
            builtin_mixed";
        let mut listed = HashSet::new();
        for group in contract.split(';') {
            let (place, reasons) = group.split_once(':').unwrap();
            let (stage, code) = place.split_once('/').unwrap();
            for reason in reasons.split(',') {
                listed.insert((
                    stage.to_owned(),
                    code.parse::<u16>().unwrap(),
                    reason.to_owned(),
                ));
            }
        }
        let ours: HashSet<_> = PERMANENT
            .iter()
            .map(|(s, c, r)| (s.as_str().to_owned(), *c, r.as_str().to_owned()))
            .collect();
        assert_eq!(ours, listed);
        assert_eq!(ours.len(), PERMANENT.len());
        let answer = |stage, code, reason| {
            Answer {
                stage,
                code,
                reason,
            }
            .allowed()
        };
        assert!(answer(Stage::Eod, 550, Reason::OfficialVirus));
        assert!(!answer(Stage::Eod, 554, Reason::OfficialVirus));
        assert!(!answer(Stage::Rcpt, 550, Reason::OfficialVirus));
        assert!(answer(Stage::Eod, 451, Reason::SpoolFinish));
        assert!(!answer(Stage::Eod, 451, Reason::Ok));
        assert!(answer(Stage::Eod, 250, Reason::Accepted));
    }
}
