"""Forward bounded gateway facts. CloudWatch delivery is independent of SMTP and never exports raw diagnostic text."""
import itertools
import json
import os
from pathlib import Path
import sys
import subprocess
import time
import urllib.request

# -I deliberately excludes the working directory. Import only the helpers in the root-owned pinned checkout.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from facts import project
from sensors import sample

STATE = Path("/var/lib/nightmail-mx/journal-cursor")
PLANNED = STATE.with_name("planned-stop")
MAX_BATCH = 1000 * 1024

def publish(url, records):
    req = urllib.request.Request(url, data=json.dumps({"logEvents": records}, separators=(",",":")).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as response:
        status = json.load(response)
        if "rejectedLogEventsInfo" in status:
            # PutLogEvents accepted the remaining events. Replaying them duplicates counts forever.
            print("CloudWatch omitted out-of-window log events", file=sys.stderr)

def envelope(timestamp, fact):
    return {"timestamp": timestamp, "fact": fact}

def clock_quality(fact, os_sample, ts):
    # Only enrich a contemporaneous heartbeat. Do not attach a current clock to old ACKs on journal replay.
    if os_sample and abs(ts-os_sample["at"]) <= 45000:
        fact["clock_error_ms"] = os_sample["clock_error_ms"]
        fact["ack_clock_known"] = os_sample["ack_clock_known"]
    else:
        fact["clock_error_ms"] = None
        fact["ack_clock_known"] = False

def heartbeat(fact, cid, prior, planned, os_sample, ts):
    boot = fact.get("boot_id")
    if not boot: return prior
    if prior.get("boot") and prior["boot"] != boot:
        fact["unplanned_restart"] = not (prior.get("container") and prior["container"] == planned)
    clock_quality(fact, os_sample, ts)
    return {"boot":boot, "container":cid}

def checkpoint(value):
    temp = STATE.with_suffix(".new")
    temp.write_text(json.dumps(value))
    os.replace(temp, STATE)

def batch(url, os_sample=None):
    now = int(time.time()*1000)
    # Output is ordered oldest first. Stop at the batch boundary; resume only after AWS acknowledges delivery.
    previous = json.loads(STATE.read_text()) if STATE.exists() else {}
    if "cursor" in previous:
        start = ["--after-cursor", previous["cursor"]]
    else:
        start = ["--since", "@"+str(previous["micros"]//1000000)] if previous else ["--since", "14 days ago"]
    prior = previous.get("gateway", {})
    planned = PLANNED.read_text().strip() if PLANNED.exists() else None
    size = 0
    cmd = ["journalctl", "--all", "--no-pager", "-o", "json", *start, "CONTAINER_NAME=mx-gateway"]
    records, cursor, count = [], None, 0
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
        try:
            for line in itertools.islice(proc.stdout, 256):
                row = json.loads(line)
                ts = int(row["__REALTIME_TIMESTAMP"])//1000
                if records and ts - records[0]["timestamp"] >= 86400000:
                    break
                try:
                    event = json.loads(row["MESSAGE"])
                except (KeyError, TypeError, ValueError, UnicodeError):
                    event = None
                fact = project(event) if isinstance(event, dict) else None
                next_boot = prior
                if fact and now-13*86400000 <= ts <= now+3600000:
                    if fact["code"] == "MX_HOST":
                        next_boot = heartbeat(fact, row.get("CONTAINER_ID_FULL"), prior, planned, os_sample, ts)
                    elif fact["code"] == "MX_MESSAGE":
                        clock_quality(fact, os_sample, ts)
                    record = envelope(ts, fact)
                    cost = len(json.dumps(record, separators=(",",":")).encode())+26
                    if size and size+cost > MAX_BATCH: break
                    if cost <= MAX_BATCH:
                        records.append(record)
                        size += cost
                    else:
                        print("Oversized host record omitted", file=sys.stderr)
                prior = next_boot
                cursor, count = {"cursor":row["__CURSOR"], "micros":int(row["__REALTIME_TIMESTAMP"]), "gateway":prior}, count+1
            else:
                if count < 256 and proc.wait() != 0:
                    if "cursor" in previous:
                        # Vacuum can remove a saved cursor. Replay from that second; bounded duplicates beat a gap.
                        checkpoint({k:v for k,v in previous.items() if k != "cursor"})
                    raise RuntimeError("journal read failed")
        finally:
            proc.terminate()
    if records:
        publish(url, sorted(records, key=lambda r: r["timestamp"]))
    if cursor:
        checkpoint(cursor)
    return count

def clock_ticks(error, previous):
    return previous+1 if error is None or error > 200 else 0

def run():
    url = Path("/etc/nightmail-mx/log-url").read_text().strip()
    next_sample, bad_ticks, last_sample = 0, 0, None
    while True:
        if time.monotonic() >= next_sample:
            next_sample = time.monotonic()+30
            last_sample = sample()
            bad_ticks = clock_ticks(last_sample["clock_error_ms"], bad_ticks)
            last_sample.update(at=int(time.time()*1000), clock_warning=int(bad_ticks >= 2))
            publish(url, [envelope(last_sample["at"], last_sample)])
        if batch(url, last_sample) < 256:
            time.sleep(2)

if __name__ == "__main__":
    run()
