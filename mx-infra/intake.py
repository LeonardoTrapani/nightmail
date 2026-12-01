"""Draft-4 model for the private log method. Use the shipper's projection registry, not arbitrary journal JSON."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "host"))
import facts as f
import record_model as wire


from record_model import array, choices, nullable, obj


integer = {"type":"integer", "minimum":0}
number = {"type":"number"}
boolean = {"type":"boolean"}
count = nullable(integer)
tuple_counts = {"type":"object", "patternProperties":{
    ("^" + wire.names(f.STAGES) + "/[2-5][0-9]{2}:" + wire.names(f.REASONS) + ":" + wire.names(f.WRITE) + "$"):integer}, "additionalProperties":False}
minute = obj({**dict.fromkeys(f.MINUTE,count), "replies":tuple_counts, "closed":boolean,
              "at":{"type":"string","pattern":r"^\d{4}-\d\d-\d\dT\d\d:\d\d:00Z$"}})
common = {"v":{"enum":[1]}, **dict.fromkeys(f.NUMBERS,count), **dict.fromkeys(
    ("reason","last_rpc_reason","spool_reason","close_reason"),nullable(choices(f.REASONS))),
    **dict.fromkeys(wire.ATTEMPT_FIELDS,nullable(wire.U32)),
    "slot":nullable(choices(["A","B"])), "stage":nullable(choices(f.STAGES)), "write_state":nullable(choices(f.WRITE)),
    "reply_counts":tuple_counts, "working":boolean, "ready":boolean,
    "outcome":nullable(choices(f.SCANNED | {"spool failed","no free slot","too large"})),
    "store_state":nullable(choices("stored exists failed unknown not_stored refused not_attempted".split())),
    "commit_state":nullable(choices("recorded refused accepted failed unknown zero partial not_recorded not_attempted".split())),
    "dependency":nullable(choices(["Lookup","Commit","Store","Scanner"])),
    "verdicts":nullable(obj(dict.fromkeys(("spf","dkim","dmarc","spam","virus"),
                                         nullable(choices(["PASS","FAIL","GRAY","PROCESSING_FAILED"]))))),
}
for key, values in (("check_causes",f.REASONS),("incomplete_stages",f.TIMINGS),("reasons",f.REASONS | f.PROBES)):
    common[key] = array(choices(values),len(values))

clock = {"clock_error_ms":nullable(number), "ack_clock_known":boolean}
gauge = obj(dict.fromkeys(f.PROBES | f.BUDGETS | {"sessions","data","checks","commits"},count))
host = {**clock, "minutes":array(minute,2), "boot_id":{"type":"string","pattern":"^[a-f0-9]{32}$"},
        "illegal_5xx":integer, "unplanned_restart":boolean, "cert_days":nullable(number),
        **dict.fromkeys(("used","limit","in_flight"),nullable(gauge)),
        **dict.fromkeys(("probe_age_s","probe_ms"),{"anyOf":[count,gauge]}),
        "budgets":obj(dict.fromkeys(f.BUDGETS,obj({"used":count,"limit":count}))),
        "probe_state":nullable({"anyOf":[obj(dict.fromkeys(f.PROBES,{"enum":[True,False,None,"up","down","unknown","ready","failed"]})),
                                         choices(f.LEGACY_PROBE_STATES)]})}
os_sample = {**clock,"memoryPct":number,"diskPct":number,"at":integer,"clock_warning":integer,
             **dict.fromkeys(("fd_free","conntrack_free","dnssec_good","dnssec_bogus","signature_age_s"),count)}
# Older OS ticks have no projection-loss fields. Both counters are optional during the rollout.
loss = {"projection_loss":obj(dict.fromkeys(f.CODES | {"other"}, wire.UINT)), "projection_loss_total":wire.UINT}
transition = {"probe_state":choices(wire.PROBE_STATES), **dict.fromkeys(("probe_ms","store_ms","record_ms"),count)}
extra = {"MX_HOST":host, "MX_DEPENDENCY":transition, "MX_MESSAGE":{**clock,"spamNotScanned":boolean,"scanAttempted":boolean,"commitFailed":boolean},
         "MX_SPAM_NOT_SCANNED":{"mailScan":boolean},"MX_SPAM_SCAN_UNFINISHED":{"mailScan":boolean}}

# Reference common fields once. Validate the discriminator pair separately so a heartbeat cannot masquerade as an OS tick.
codes = f.CODES | {"MX_HOST_OS"}
fields = {**common, **transition, **host, **os_sample, **loss, **extra["MX_MESSAGE"], "mailScan":boolean,
          "code":choices(codes), "message":choices(codes)}
fact = obj(fields,"code","message")
fact["oneOf"] = [obj({key:({"enum":[code]} if key in ("code","message") else transition.get(key,{}) if code == "MX_DEPENDENCY" else {})
                      for key in ({"code","message"} | ((set(os_sample) | set(loss)) if code == "MX_HOST_OS" else set(common) | set(extra.get(code,{}))))},
                     "code","message",*(sorted(os_sample) if code == "MX_HOST_OS" else ())) for code in sorted(codes)]
# The old shipper retained v=1 but never emitted the wire timestamp or level. Its closed model
# stays disjoint from the complete records; retire it only after both old queues have drained.
enrichment = {"MX_SESSION":{}, "MX_MESSAGE":extra["MX_MESSAGE"],
              "MX_HOST":{"os_clock_error_ms":wire.COUNT,"illegal_5xx":integer,"unplanned_restart":boolean,"ack_clock_known":boolean}}
versioned = []
for code, model in [*wire.RECORDS.items(), ("MX_HOST", wire.PRE_LEVER_HOST)]:
    fields = {**model["properties"], **enrichment[code], "message":{"enum":[code]}}
    versioned.append(obj(fields, *model["required"], "message"))
event = obj({"timestamp":integer, "fact":{"oneOf":[fact, *versioned]}},"timestamp","fact")
schema = obj({"logEvents":{**array(event,256),"minItems":1}},"logEvents")
print(json.dumps(schema, sort_keys=True, separators=(",",":")))
