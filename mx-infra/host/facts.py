"""Bounded projection of the gateway's v1 wire registry. Unknown strings never leave the host."""
import re

from record_model import ATTEMPT_FIELDS, U32, PROBE_STATES, RECORDS, REASONS as WIRE_REASONS, journal_model, project_value

PERMANENT = {
    ("command",500): "line_long line_discard_limit line_ending syntax_control syntax_verb syntax_helo syntax_args",
    ("mail",500): "syntax_mail", ("rcpt",500): "syntax_rcpt", ("command",502): "unsupported_command",
    ("mail",503): "need_helo nested_mail", ("rcpt",503): "need_mail", ("data",503): "need_rcpt",
    ("mail",553): "sender_invalid", ("rcpt",553): "rcpt_invalid", ("mail",555): "mail_param", ("rcpt",555): "rcpt_param",
    ("mail",552): "size_declared", ("body",552): "size_body size_excess_close",
    ("rcpt",550): "rcpt_unrecordable unclaimed account_only builtin_off removed_expired",
    ("eod",550): "official_virus builtin_spam builtin_virus builtin_nonrole builtin_mixed",
}
STAGES = set("connect command tls mail rcpt data body eod".split())
REASONS = set("""ok accepted partial quit reset rehello tls_reset vrfy out_of_service draining admission_fault
message_limit unknown_limit command_limit error_limit core_state peer_eof drain_cutoff refusal_queue_full rcpt_limit
tls_not_offered tls_already_active removed_grace removed_at_commit domain_paused upload_ip id_generation arriving_bytes
weighted_slot dns_error dns_timeout dkim_worker auth_read auth_shape rspamd_skipped rspamd_error rspamd_oversize rspamd_unreadable
rspamd_soft_reject rspamd_action clamd_incomplete clamd_limit clamd_unofficial drain_budget region_unavailable
quoted_normalized""".split())
for group in PERMANENT.values():
    REASONS.update(group.split())
for prefix, choices in {
    "conn": "global ip net", "timeout": "first command session data_idle data_total",
    "socket": "setup read write write_timeout", "tls": "wait_ip wait_global handshake_timeout handshake_error",
    "task": "panic cancelled", "lookup_slot": "ip net global", "check_slot": "ip net global",
    "spool": "open read write finish", "spool_bytes": "global net", "auth_bytes": "ip net global",
    "rspamd": "connect stall http protocol", "clamd": "connect stall protocol",
    "store": "exists denied throttled refused server_error transport timeout unknown",
    "commit": "encode zero filtered deadline", "db": "lock_timeout statement_timeout unavailable",
    "object": "missing size checksum age binding head_timeout unavailable",
}.items():
    REASONS.update(prefix+"_"+v for v in choices.split())
REASONS.update(v+"_deadline" for v in "spf dkim dmarc checks scan rspamd clamd".split())
REASONS.update(op+"_"+why for op in ("lookup","drops","commit","probe")
               for why in "timeout transport denied throttled bad_request bad_response server_error".split())
REASONS.update(WIRE_REASONS)
LEGACY_PROBE_STATES = REASONS | PROBE_STATES
CODES = set("""MX_SESSION MX_MESSAGE MX_HOST MX_DEPENDENCY MX_SPAM_NOT_SCANNED MX_SPAM_SCAN_UNFINISHED
MX_SCAN_FAILED MX_STORE_FAILED MX_COMMIT_TOO_LARGE MX_DRAIN_CUT_OFF""".split())
SCANNED = {"accepted", "not_recorded", "commit failed", "commit too large", "checks unavailable", "not stored", "refused", "virus"}
TIMINGS = set("connect greeting tls_wait tls mail rcpt data eod slot checks spf dkim dmarc rspamd clamd ask store commit reply mail_to_250 dot_to_250 connect_to_250 session".split())
NUMBERS = set("""seq open size commands mail_n rcpt_n data_n accepted_n rcpt_kept body_bytes
session reply_class reply_code uptime_s config_version config_age_s""".split()) | {t+"_ms" for t in TIMINGS}
BUDGETS = set("connections spool_bytes check_slots auth_bytes handshakes rss_bytes filesystem_bytes filesystem_inodes arriving_bytes".split())
PROBES = set("lookup commit recording store scanner clamd rspamd resolver dns draining".split())
MINUTE = set("sessions_started sessions_ended messages_started messages_ended accept_errors lookup_hits lookup_misses".split())
WRITE = {"written", "failed", "none"}
def integer(v):
    return type(v) is int and 0 <= v < 2**53

def one(v, allowed):
    return isinstance(v, str) and v in allowed

def fields(d, keys):
    return {k:v for k,v in d.items() if k in keys and (integer(v) or v is None)}

def illegal(stage, code, reason):
    return type(code) is int and 500 <= code <= 599 and not one(reason, PERMANENT.get((stage, code), "").split())

def counts(d, registry=REASONS):
    safe, bad = {}, 0
    for k, v in d.items():
        if type(v) is not int or not 0 < v < 2**64:
            continue
        match = re.fullmatch(r"([^/:]*)/([2-5][0-9]{2}):([^:]*):([^:]*)", k)
        if not match:
            continue
        stage, code, reason, written = match.groups()
        if illegal(stage, int(code), reason) or (code.startswith("5") and reason not in registry):
            bad += v
        if stage in STAGES and reason in registry and written in WRITE:
            safe[k] = v
    return safe, bad

# F1 can return an official-virus refusal before populating verdicts. These are the
# rspamd causes that produce PROCESSING_FAILED; connection failures have their own alarm.
RSPAMD_NOT_SCANNED = set("rspamd_skipped rspamd_error rspamd_oversize rspamd_unreadable rspamd_soft_reject rspamd_action".split())


def message_signals(result):
    spam = (result.get("verdicts") or {}).get("spam")
    skipped = spam == "PROCESSING_FAILED" or not RSPAMD_NOT_SCANNED.isdisjoint(result.get("check_causes", ()))
    if skipped or result.get("outcome") in SCANNED or result.get("checks_ms") is not None or spam is not None:
        result["scanAttempted"] = True
    if skipped:
        result["spamNotScanned"] = True
    state = result.get("commit_state")
    # Both projections bound non-null tries to u32. The wire uses "recorded"; the legacy model also accepts "accepted" and "partial".
    attempted = (result.get("commit_tries") or 0) > 0
    unconfirmed_attempt = attempted and state not in ("recorded","accepted","partial")
    if state in ("refused","zero","unknown","failed","not_recorded") or unconfirmed_attempt or result.get("reason") == "commit_encode":
        result["commitFailed"] = True

def count_loss(loss, code, amount=1):
    key = code if isinstance(code, str) and code in CODES else "other"
    loss[key] = min(2**53-1, loss.get(key, 0) + amount)

def project(event, losses=None):
    code = event.get("code", event.get("message"))
    if not one(code, CODES) or event.get("id") == "probe" or event.get("probe") is True:
        return None
    if code in RECORDS and ("v" in event or {"timestamp","level","boot_id","seq"} <= event.keys()):
        try:
            result = project_value(event, journal_model(code, event))
        except (KeyError, ValueError):
            if losses is not None:
                count_loss(losses, code)
            # Never fall back to the partial legacy projection on a malformed wire record.
            return None
        result["message"] = code
        if code == "MX_MESSAGE":
            message_signals(result)
        elif code == "MX_HOST":
            # Include unexpected permanent reasons in the alarm count without exporting their text.
            result["illegal_5xx"] = max(counts(bucket["replies"], WIRE_REASONS)[1] for bucket in event["minutes"])
        return result

    result = {"code": code, "message": code, **fields(event, NUMBERS)}
    for key in ATTEMPT_FIELDS:
        if key in event:
            value = event[key]
            if value is None or type(value) is int and 0 <= value <= U32["maximum"]:
                result[key] = value
    # Older scanner diagnostics identify the message; newer unlabelled diagnostics can be probes.
    if code in {"MX_SPAM_NOT_SCANNED","MX_SPAM_SCAN_UNFINISHED"} and event.get("id"):
        result["mailScan"] = True
    for k, choices in {
        "stage":STAGES, "reason":REASONS, "last_rpc_reason":REASONS, "spool_reason":REASONS,
        "close_reason":REASONS, "slot":{"A","B"}, "write_state":WRITE,
        "outcome":SCANNED | {"spool failed","no free slot","too large"},
        "store_state":{"stored","exists","failed","unknown","not_stored","refused","not_attempted"},
        "commit_state":{"recorded","refused","accepted","failed","unknown","zero","partial","not_recorded","not_attempted"},
        "dependency":{"Lookup","Commit","Store","Scanner"},
    }.items():
        if k in event and (event[k] is None or one(event[k], choices)):
            result[k] = event[k]
    for k in ("working","ready"):
        if type(event.get(k)) is bool: result[k] = event[k]
    for k, allowed in (("check_causes",REASONS), ("incomplete_stages",TIMINGS), ("reasons",REASONS | PROBES)):
        if isinstance(event.get(k), list): result[k] = [v for v in event[k] if one(v, allowed)][:len(allowed)]
    if isinstance(event.get("reply_counts"), dict):
        # A sampled session's tuple counts are diagnostic only. The pager reads MX_HOST minutes.
        result["reply_counts"], _ = counts(event["reply_counts"])
    verdicts = event.get("verdicts")
    if isinstance(verdicts, dict):
        result["verdicts"] = {k:v for k,v in verdicts.items() if k in ("spf","dkim","dmarc","spam","virus")
                              and (v is None or one(v, {"PASS","FAIL","GRAY","PROCESSING_FAILED"}))}
    if verdicts is None and "verdicts" in event:
        result["verdicts"] = None
    if code == "MX_MESSAGE":
        message_signals(result)
    if code == "MX_DEPENDENCY":
        if one(event.get("probe_state"),PROBE_STATES):
            result["probe_state"] = event["probe_state"]
        result.update(fields(event,("probe_ms","store_ms","record_ms")))
    if code != "MX_HOST":
        return result
    boot = event.get("boot_id")
    if isinstance(boot, str) and re.fullmatch("[0-9a-f]{32}", boot): result["boot_id"] = boot
    for k in ("cert_days","clock_error_ms"):
        if k in event and (event[k] is None or type(event[k]) in (int,float) and abs(event[k]) < 2**53):
            result[k] = event[k]
    for k in ("probe_age_s","probe_ms","used","limit","in_flight"):
        if k in event and event[k] is None: result[k] = None
        if isinstance(event.get(k), dict): result[k] = fields(event[k], PROBES | BUDGETS | {"sessions","data","checks","commits"})
    for k in ("probe_age_s","probe_ms"):
        if integer(event.get(k)): result[k] = event[k]
    probes = event.get("probe_state")
    if "probe_state" in event:
        result["probe_state"] = {k:v for k,v in probes.items() if k in PROBES and
                                 (type(v) is bool or v is None or one(v,{"up","down","unknown","ready","failed"}))} if isinstance(probes,dict) else None
        if one(probes,LEGACY_PROBE_STATES): result["probe_state"] = probes
    if isinstance(event.get("budgets"),dict):
        result["budgets"] = {k:fields(v, {"used","limit"}) for k,v in event["budgets"].items() if k in BUDGETS and isinstance(v,dict)}
    if isinstance(event.get("minutes"),list):
        result["minutes"] = []
        for item in event["minutes"][:2]:
            if not isinstance(item,dict): continue
            minute = fields(item, MINUTE)
            if isinstance(item.get("at"),str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:00Z", item["at"]):
                minute["at"] = item["at"]
            if type(item.get("closed")) is bool: minute["closed"] = item["closed"]
            if isinstance(item.get("replies"),dict):
                minute["replies"], bad = counts(item["replies"])
                result["illegal_5xx"] = max(result.get("illegal_5xx",0), bad)
            result["minutes"].append(minute)
    return result
