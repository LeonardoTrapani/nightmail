"""The versioned gateway wire fields shared by the journal projector and the private intake model."""
import re


def obj(properties, *required):
    model = {"type":"object", "properties":properties, "additionalProperties":False}
    if required:
        model["required"] = sorted(required)
    return model


def record(properties):
    # F1 uses explicit nulls. A missing field is not a null measurement.
    return obj(properties, *properties)


def choices(values):
    return {"enum":sorted(values)}


def nullable(model):
    return {"anyOf":[model, {"type":"null"}]}


def array(items, limit):
    return {"type":"array", "items":items, "maxItems":limit}


# Stable wire codes, compared with gateway/core/src/reason.rs by the premerge check.
REASONS = set("""
ok accepted quit reset rehello vrfy out_of_service draining conn_global conn_ip conn_net admission_fault
message_limit unknown_limit command_limit error_limit core_state timeout_first timeout_command
timeout_session timeout_data_idle timeout_data_total peer_eof socket_setup socket_read socket_write
socket_write_timeout tls_wait_ip tls_wait_global tls_handshake_timeout tls_handshake_error drain_cutoff drain_budget
task_panic task_cancelled refusal_queue_full line_long line_discard_limit line_ending syntax_control
syntax_verb syntax_helo syntax_args syntax_mail syntax_rcpt unsupported_command need_helo nested_mail
need_mail need_rcpt sender_invalid rcpt_invalid mail_param rcpt_param size_declared size_body
size_excess_close rcpt_unrecordable unclaimed official_virus builtin_spam builtin_virus builtin_nonrole
builtin_mixed rcpt_limit tls_not_offered tls_already_active lookup_slot_ip lookup_slot_net
lookup_slot_global upload_ip id_generation spool_open spool_write spool_finish spool_bytes_global tls_wait_net
arriving_bytes_global arriving_bytes_net
spool_bytes_net check_slot_ip check_slot_net check_slot_global rspamd_connect rspamd_stall rspamd_http
rspamd_protocol clamd_connect clamd_stall clamd_protocol no_transaction checks_deadline scan_deadline auth_read
spf_deadline dkim_deadline dmarc_deadline dns_error dns_timeout auth_bytes_ip auth_bytes_net auth_bytes_global dkim_worker
rspamd_skipped rspamd_error rspamd_oversize rspamd_unreadable rspamd_soft_reject rspamd_action
clamd_incomplete clamd_limit clamd_unofficial store_exists store_denied store_throttled store_refused
store_server_error store_transport store_timeout store_unknown object_unavailable region_unavailable
commit_encode commit_zero lookup_timeout lookup_transport lookup_denied lookup_throttled lookup_bad_request
lookup_bad_response lookup_server_error drops_timeout drops_transport drops_denied drops_throttled
drops_bad_request drops_bad_response drops_server_error commit_timeout commit_transport commit_denied
commit_throttled commit_bad_request commit_bad_response commit_server_error commit_deadline commit_unknown
object_mismatch db_write_failed probe_timeout probe_transport probe_denied probe_throttled probe_bad_request
probe_bad_response probe_server_error probe_key probe_late probe_cut_off probe_ok probe_failed call_ok
calls_failed no_evidence not_answered
""".split())
CONFIG_FAILURES = set("""config_timeout config_transport config_denied config_throttled config_bad_request
config_bad_response config_server_error config_signature config_mismatch config_version_old""".split())
REASONS.update(CONFIG_FAILURES | {"config_pending", "lever_drain", "lever_domain", "lever_network"})
# The recording operation returns a store cause, a probe RPC cause, or its own bounded result.
# Keep the scalar values accepted from gateways predating the recording probe as well.
PROBE_STATES = {r for r in REASONS if r.startswith("store_") or r.startswith("probe_")} - {"probe_ok","probe_failed"}
PROBE_STATES.update("""ok object_unavailable region_unavailable object_mismatch db_write_failed
store_failed commit_failed commit_unreadable object_check_failed commit_refused""".split())
HOST_REASONS = "lookup commit store scanner draining no_evidence drained config_pending drain_probes".split()
STAGES = "connect command tls mail rcpt data body eod".split()
WRITES = "written failed none".split()
MESSAGE_TIMES = """connect greeting tls_wait tls mail rcpt data eod slot checks spf dkim dmarc rspamd clamd
ask store commit reply mail_to_250 dot_to_250 connect_to_250""".split()
SESSION_TIMES = MESSAGE_TIMES[:4]
BUDGETS = """connections spool_bytes check_slots auth_bytes handshakes rss_bytes filesystem_bytes
filesystem_inodes arriving_bytes""".split()
UINT = {"type":"integer", "minimum":0, "maximum":2**64-1}
ATTEMPT_FIELDS = ("store_tries", "commit_tries")
U32 = {"type":"integer", "minimum":0, "maximum":2**32-1}
BOOL = {"type":"boolean"}
COUNT = nullable(UINT)
REASON = choices(REASONS)


def names(words):
    return "(?:" + "|".join(sorted(words)) + ")"


def histogram(pattern):
    # Keys have a finite vocabulary. The existing request/batch byte limit also bounds sparse histograms.
    return {"type":"object", "patternProperties":{"^"+pattern+"$":UINT}, "additionalProperties":False}


# A bodyless session with no refusal is counted under no_transaction, but its refusal list is empty.
REFUSAL_REASONS = REASONS - {"no_transaction"}
BY_REASON = histogram(names(REASONS))
REPLIES = histogram(names(STAGES) + "/[2-5][0-9]{2}:" + names(REASONS) + ":" + names(WRITES))
MINUTE = record({
    **dict.fromkeys("gap_minutes sessions_started sessions_ended messages_started messages_ended accept_errors lookup_hits lookup_misses".split(), UINT),
    "at":nullable({"type":"string", "pattern":r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:00Z$"}),
    "closed":BOOL, "replies":REPLIES, "sessions_without_body":BY_REASON, "sampled_out":BY_REASON,
})
# Older gateways and queued log batches have neither counter. Keep absence distinct from zero.
CHECKS = record(dict.fromkeys("spf dkim dmarc spam virus".split(),record({"reached":UINT,"not_evaluated":UINT})))
MINUTE["properties"].update(checks=CHECKS, staged_unconfirmed=UINT)
COMMON = {
    "v":{"enum":[1]}, "level":{"enum":["INFO"]}, "seq":UINT, "slot":nullable(choices(["A","B"])),
    "boot_id":{"type":"string", "pattern":"^[0-9a-f]{32}$"},
    "timestamp":{"type":"string", "pattern":r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$"},
}
ANSWER = {
    "session":UINT, "reply_code":COUNT, "reply_class":COUNT, "stage":choices(STAGES), "write_state":choices(WRITES),
    "reason":nullable(REASON), "close_reason":nullable(REASON),
}
VERDICTS = record(dict.fromkeys("spf dkim dmarc spam virus".split(), choices(["PASS","FAIL","GRAY","PROCESSING_FAILED"])))
# The only fields absent from complete v1 heartbeats written before the gateway applied operator rules.
LEVER_FIELDS = {"config_ms":COUNT, "config_reason":nullable(choices(CONFIG_FAILURES)), "config_stale":BOOL,
                "levers":record({"drain":BOOL, "networks":UINT, "domains":UINT})}
WIRE = {
    "MX_SESSION": {
        **ANSWER, **dict.fromkeys("weight commands mail_n rcpt_n data_n accepted_n session_ms".split(), UINT),
        "refusals":{**array(choices(REFUSAL_REASONS),len(REFUSAL_REASONS)), "uniqueItems":True},
        "reply_counts":REPLIES, "incomplete_stages":array(choices(SESSION_TIMES),len(SESSION_TIMES)),
        **{name+"_ms":COUNT for name in SESSION_TIMES},
    },
    "MX_MESSAGE": {
        **ANSWER, **dict.fromkeys(("body_bytes","rcpt_n"), UINT), **dict.fromkeys(ATTEMPT_FIELDS, U32), "rcpt_kept":COUNT,
        "store_state":nullable(choices("stored exists refused unknown".split())),
        "commit_state":nullable(choices("recorded zero refused unknown".split())),
        "last_rpc_reason":nullable(REASON), "spool_reason":nullable(REASON), "verdicts":nullable(VERDICTS),
        "check_causes":array(REASON,len(REASONS)), "incomplete_stages":array(choices(MESSAGE_TIMES),len(MESSAGE_TIMES)),
        **{name+"_ms":COUNT for name in MESSAGE_TIMES},
    },
    "MX_HOST": {
        "ready":BOOL, "final":BOOL, "reasons":array(choices(HOST_REASONS),len(HOST_REASONS)),
        "probe_state":nullable(choices(PROBE_STATES)),
        "probe_age_s":COUNT, "probe_ms":COUNT,
        "budgets":record(dict.fromkeys(BUDGETS,record({"used":COUNT,"limit":COUNT}))),
        "in_flight":record(dict.fromkeys("sessions data checks commits".split(),UINT)),
        # records.rs retains eight closed buckets and appends the current open bucket.
        "minutes":{**array(MINUTE,9), "minItems":1}, "minutes_lost":UINT, "clock_steps_back":UINT,
        "sampling":record({"first":UINT,"every":UINT}),
        "log":nullable(record(dict.fromkeys("queued dropped_lines dropped_heartbeats write_errors".split(),UINT))),
        "uptime_s":UINT, "clock_error_ms":COUNT, "config_version":COUNT, "config_age_s":COUNT, **LEVER_FIELDS,
        "cert_days":nullable({"type":"integer","minimum":-(2**63),"maximum":2**63-1}),
    },
}
RECORDS = {code:record({"code":{"enum":[code]}, **COMMON, **fields}) for code, fields in WIRE.items()}

# Both shapes are closed. A partial set of lever fields is never a pre-lever heartbeat.
PRE_LEVER_HOST = record({k:v for k,v in RECORDS["MX_HOST"]["properties"].items() if k not in LEVER_FIELDS})


def journal_model(code, event):
    if code == "MX_HOST" and LEVER_FIELDS.keys().isdisjoint(event):
        return PRE_LEVER_HOST
    return RECORDS[code]


def project_value(value, model):
    """Copy only declared fields, preserving nulls. Reject malformed required values before batching."""
    if "anyOf" in model:  # All wire unions are nullable.
        return None if value is None else project_value(value, model["anyOf"][0])
    if "enum" in model:
        if type(value) is not bool and value in model["enum"]:
            return value
    elif model["type"] == "object" and isinstance(value, dict):
        if "properties" in model:
            return {k:project_value(value[k], child) for k,child in model["properties"].items()
                    if k in value or k in model["required"]}
        (pattern, child), = model["patternProperties"].items()
        return {k:project_value(v, child) for k,v in value.items() if re.fullmatch(pattern, k)}
    elif model["type"] == "array" and isinstance(value, list):
        if model.get("minItems",0) <= len(value) <= model["maxItems"]:
            items = [project_value(v,model["items"]) for v in value]
            if not model.get("uniqueItems") or len(set(items)) == len(items):
                return items  # Keep the gateway's reason order.
    elif model["type"] == "integer" and type(value) is int and model["minimum"] <= value <= model["maximum"]:
        return value
    elif model["type"] == "boolean" and type(value) is bool:
        return value
    elif model["type"] == "string" and isinstance(value,str) and re.fullmatch(model["pattern"],value):
        return value
    raise ValueError("invalid gateway record field")
