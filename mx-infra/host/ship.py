"""Forward bounded gateway facts. CloudWatch delivery is independent of SMTP and never exports raw diagnostic text."""
import itertools
import json
import os
from pathlib import Path
import sys
import subprocess
import time
import urllib.error
import urllib.request

# -I deliberately excludes the working directory. Import only the helpers in the root-owned pinned checkout.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from facts import count_loss, project
from sensors import sample

STATE = Path("/var/lib/nightmail-mx/journal-cursor")
PLANNED = STATE.with_name("planned-stop")
MAX_BATCH = 1000 * 1024
MAX_FRAGMENT_ROWS = 512  # Across both streams; deterministic on journal replay.

def publish(url, records):
    req = urllib.request.Request(url, data=json.dumps({"logEvents": records}, separators=(",",":")).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as response:
        status = json.load(response)
        if "rejectedLogEventsInfo" in status:
            # PutLogEvents accepted the remaining events. Replaying them duplicates counts forever.
            print("CloudWatch omitted out-of-window log events", file=sys.stderr)

def deliver(url, records, loss):
    try:
        publish(url, records)
    except urllib.error.HTTPError as error:
        # The request validator or PutLogEvents rejected this request without accepting any events.
        # Never discard rows on permissions, throttling or an ambiguous downstream error.
        if error.code != 400:
            raise
        body = error.read(4096)
        try:
            reason = json.loads(body)
        except (ValueError, UnicodeError):
            reason = None
        if not isinstance(reason, dict):
            raise
        invalid_parameter = str(reason.get("__type", "")).split("#")[-1] == "InvalidParameterException"
        if reason.get("message") != "Invalid request body" and not invalid_parameter:
            raise
        if len(records) == 1:
            count_loss(loss, records[0]["fact"]["code"])
        else:
            middle = len(records)//2
            deliver(url, records[:middle], loss)
            deliver(url, records[middle:], loss)

class PartialLine:
    def __init__(self, ident, expires):
        self.ident = ident
        self.expires = expires
        self.ordinal = 1
        self.data = bytearray()

    def discard(self, loss):
        if self.data is not None:
            count_loss(loss, "other")
            self.data = None  # Keep the ID, so subsequent chunks cannot start a new line.

    def append(self, row, loss):
        if self.data is None:
            return
        value = row.get("MESSAGE")
        # journalctl encodes non-UTF8 MESSAGE fields as arrays of bytes.
        try:
            if isinstance(value, str):
                chunk = value.encode()
            elif isinstance(value, list):
                chunk = bytes(value)
            else:
                chunk = None
        except (ValueError, TypeError):
            chunk = None
        if (row.get("CONTAINER_PARTIAL_ORDINAL") != str(self.ordinal)
                or chunk is None or len(self.data) + len(chunk) > MAX_BATCH):
            self.discard(loss)
        else:
            self.data.extend(chunk)
            self.ordinal += 1

class JournalReader:
    """The durable delivery cursor never points inside a partial line."""
    def __init__(self):
        self.position = None
        self.loss = {}
        self.fragments = {}  # Docker journals stdout at INFO and stderr at ERR.
        self.container = None
        self.rows = 0

    def message(self, row):
        self.rows += 1
        container = row.get("CONTAINER_ID_FULL")
        for part in self.fragments.values():
            if self.container != container or self.rows >= part.expires:
                part.discard(self.loss)
        if self.container != container:
            self.fragments.clear()
            self.container = container
        stream = row.get("PRIORITY", "6")
        if stream not in ("3", "6"):
            return None
        part = self.fragments.get(stream)
        ident = row.get("CONTAINER_PARTIAL_ID")
        if part and part.ident != ident:
            part.discard(self.loss)
            del self.fragments[stream]
            part = None
        if not ident:
            if row.get("CONTAINER_PARTIAL_MESSAGE") == "true":
                count_loss(self.loss, "other")
                return None
            return row.get("MESSAGE")
        if part is None:
            part = self.fragments[stream] = PartialLine(ident, self.rows + MAX_FRAGMENT_ROWS)
        part.append(row, self.loss)
        if row.get("CONTAINER_PARTIAL_LAST") == "true":
            del self.fragments[stream]
            return part.data
        return None

def envelope(timestamp, fact):
    return {"timestamp": timestamp, "fact": fact}

def clock_quality(fact, os_sample, ts):
    # Only enrich a contemporaneous heartbeat. Do not attach a current clock to old ACKs on journal replay.
    fresh = os_sample and abs(ts-os_sample["at"]) <= 45000
    # An F1 heartbeat owns its clock field (including null); the measured OS gauge is sent separately.
    if not (fact.get("v") == 1 and fact["code"] == "MX_HOST"):
        fact["clock_error_ms"] = os_sample["clock_error_ms"] if fresh else None
    else:
        fact["os_clock_error_ms"] = os_sample["clock_error_ms"] if fresh else None
    fact["ack_clock_known"] = os_sample["ack_clock_known"] if fresh else False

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

def saved_position():
    return json.loads(STATE.read_text()) if STATE.exists() else {}

def batch(url, os_sample=None, reader=None):
    now = int(time.time()*1000)
    # Output is ordered oldest first. Stop at the batch boundary; resume only after AWS acknowledges delivery.
    reader = reader or JournalReader()
    saved = saved_position()
    previous = reader.position or saved
    if "cursor" in previous:
        start = ["--after-cursor", previous["cursor"]]
    else:
        start = ["--since", "@"+str(previous["micros"]//1000000)] if "micros" in previous else ["--since", "14 days ago"]
    prior = previous.get("gateway", {})
    planned = PLANNED.read_text().strip() if PLANNED.exists() else None
    size = 0
    cmd = ["journalctl", "--all", "--no-pager", "-o", "json", *start, "CONTAINER_NAME=mx-gateway"]
    records, cursor, count = [], None, 0

    def flush():
        nonlocal size
        if records:
            deliver(url, sorted(records, key=lambda r: r["timestamp"]), reader.loss)
            records.clear()
            size = 0

    def persist(safe_cursor=None):
        # During a partial, restarts replay from the last complete line. Keep per-type
        # totals already accounted in that span even after the OS tick drains its delta.
        seen = saved.get("partial_loss_seen", {})
        pending = saved.get("projection_loss", {})
        for code, total in reader.loss.items():
            delta = total - seen.get(code, 0)
            if delta > 0:
                count_loss(pending, code, delta)
                seen[code] = total
        if pending:
            saved["projection_loss"] = pending
        if safe_cursor is not None:
            saved.update(safe_cursor)
            saved.pop("partial_loss_seen", None)
        elif seen:
            saved["partial_loss_seen"] = seen
        checkpoint(saved)
        if safe_cursor is not None:
            reader.loss.clear()

    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as proc:
        try:
            for line in itertools.islice(proc.stdout, 256):
                row = json.loads(line)
                ts = int(row["__REALTIME_TIMESTAMP"])//1000
                if cursor and not reader.fragments and row.get("CONTAINER_PARTIAL_ID"):
                    flush()
                    persist(cursor)
                message = reader.message(row)
                try:
                    event = json.loads(message)
                except (TypeError, ValueError, RecursionError):
                    if isinstance(message, bytearray):
                        count_loss(reader.loss, "other")
                    event = None
                fact = project(event, reader.loss) if isinstance(event, dict) else None
                next_boot = prior
                if fact and now-13*86400000 <= ts <= now+3600000:
                    if fact["code"] == "MX_HOST":
                        next_boot = heartbeat(fact, row.get("CONTAINER_ID_FULL"), prior, planned, os_sample, ts)
                    elif fact["code"] == "MX_MESSAGE":
                        clock_quality(fact, os_sample, ts)
                    record = envelope(ts, fact)
                    cost = len(json.dumps(record, separators=(",",":")).encode())+26
                    if records and (size + cost > MAX_BATCH or ts - records[0]["timestamp"] >= 86400000):
                        flush()
                    if cost <= MAX_BATCH:
                        records.append(record)
                        size += cost
                    else:
                        count_loss(reader.loss, fact["code"])
                prior = next_boot
                cursor, count = {"cursor":row["__CURSOR"], "micros":int(row["__REALTIME_TIMESTAMP"]), "gateway":prior}, count+1
            else:
                if count < 256 and proc.wait() != 0:
                    if "cursor" in saved:
                        # Vacuum can remove a saved cursor. Replay from that second; bounded duplicates beat a gap.
                        checkpoint({k:v for k,v in saved.items() if k not in ("cursor","partial_loss_seen")})
                    raise RuntimeError("journal read failed")
        finally:
            proc.terminate()
    if cursor:
        if reader.fragments:
            flush()
            if reader.loss != saved.get("partial_loss_seen", {}):
                persist()
            reader.position = cursor
        else:
            flush()
            persist(cursor)
            reader.position = None
    return count

def clock_ticks(error, previous):
    return previous+1 if error is None or error > 200 else 0

def publish_sample(url, sample):
    saved = saved_position()
    loss = saved.get("projection_loss", {})
    sample.update(projection_loss=loss, projection_loss_total=min(sum(loss.values()), 2**53-1))
    publish(url, [envelope(sample["at"], sample)])
    if loss:
        del saved["projection_loss"]
        checkpoint(saved)

def run():
    url = Path("/etc/nightmail-mx/log-url").read_text().strip()
    next_sample, bad_ticks, last_sample = 0, 0, None
    reader = JournalReader()
    while True:
        if time.monotonic() >= next_sample:
            next_sample = time.monotonic()+30
            last_sample = sample()
            bad_ticks = clock_ticks(last_sample["clock_error_ms"], bad_ticks)
            last_sample.update(at=int(time.time()*1000), clock_warning=int(bad_ticks >= 2))
            publish_sample(url, last_sample)
        if batch(url, last_sample, reader) < 256:
            time.sleep(2)

if __name__ == "__main__":
    run()
