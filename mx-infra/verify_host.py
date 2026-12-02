"""Offline executable checks of the actual host helpers; no Docker, DNS request, IMDS connection or AWS SDK call."""
import datetime
import errno
import io
import json
import os
import re
import subprocess
import shlex
import smtplib
import socket
import sys
import time
import tempfile
import urllib.error
import runpy
from pathlib import Path
from unittest.mock import MagicMock, patch

host = Path(__file__).parent / "host"
# A read can straddle a peer finishing recovery. Attribute the result to the start of the read.
def target_sample_start():
    start = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    end = start + datetime.timedelta(seconds=9)
    aws, clock = MagicMock(), MagicMock()
    clock.now.return_value = start
    def describe(**_):
        clock.now.return_value = end
        return {"TargetHealthDescriptions":[]}
    client = aws.client.return_value
    client.describe_target_health.side_effect = describe
    with patch.dict(sys.modules, {"boto3":aws}), patch.dict(os.environ, {"SLOTS":"{}", "GROUP":"test", "TOPIC":"test", "STAGE":"dev"}):
        handler = runpy.run_path(str(host.parent / "monitor/targets.py"))["handler"]
        with patch.object(datetime, "datetime", clock):
            handler({}, None)
    message = json.loads(client.publish.call_args.kwargs["Message"])
    assert message["sampledAt"] == start.isoformat(), "target observations belong to the start of the AWS read"

target_sample_start()
def split_heartbeat():
    sys.path.insert(0, str(host.resolve()))
    import ship
    with tempfile.TemporaryDirectory() as d, patch("subprocess.Popen") as spawn:
        ship.STATE, ship.PLANNED = Path(d)/"cursor", Path(d)/"planned"
        stamp = str(time.time_ns()//1000)
        def row(cursor, message, **more):
            return json.dumps({"__CURSOR":str(cursor),"__REALTIME_TIMESTAMP":stamp,"MESSAGE":message,**more}).encode()+b"\n"
        raw = sys.stdin.buffer.read()
        chunk = 16384
        assert len(raw) > chunk
        parts = []
        for i,start in enumerate(range(0,len(raw),chunk)):
            last = start+chunk >= len(raw)
            meta = {"CONTAINER_PARTIAL_ID":"beat","CONTAINER_PARTIAL_ORDINAL":str(i+1),"CONTAINER_PARTIAL_LAST":str(last).lower()}
            if not last:
                meta["CONTAINER_PARTIAL_MESSAGE"] = "true"
            parts.append(row(256+i,raw[start:start+chunk].decode(),**meta))
        proc = spawn.return_value.__enter__.return_value
        proc.wait.return_value = 0
        reader = ship.JournalReader()
        with patch.object(ship,"publish") as sent:
            proc.stdout = io.BytesIO(b"".join(row(i,"{}") for i in range(1,256))+parts[0])
            assert ship.batch("unused",reader=reader) == 256
            assert json.loads(ship.STATE.read_text())["cursor"] == "255", "checkpoint inside a fragment"
            sent.assert_not_called()
            proc.stdout = io.BytesIO(b"".join(parts[1:]))
            ship.batch("unused",reader=reader)
            assert "--after-cursor" in spawn.call_args.args[0] and "256" in spawn.call_args.args[0]
            assert sent.call_count == 1, "split heartbeat never delivered"
            print(json.dumps(sent.call_args.args[1][0]["fact"]))
            assert json.loads(ship.STATE.read_text())["cursor"] == str(255+len(parts))


if sys.argv[1:] == ["--split-heartbeat"]:
    split_heartbeat()
    sys.exit(0)

# Independent Python processes must generate identical deployment inputs (including a saved audit plan).
def intake_schema(seed):
    return subprocess.check_output([sys.executable,"-B",str(host.parent/"intake.py")],
                                   env={**os.environ,"PYTHONHASHSEED":str(seed)})
assert intake_schema(1) == intake_schema(2), "log deployment hash must be stable across preview and update"
ship = runpy.run_path(str(host / "ship.py"))
event = {"message": "MX_DEPENDENCY", "working": False, "dependency": "Store", "id": "ignored", "error": "ignored"}
assert ship["project"](event) == {"code": "MX_DEPENDENCY", "message": "MX_DEPENDENCY", "working": False, "dependency": "Store"}
assert ship["project"]({"message": "not an exported event"}) is None
assert ship["project"]({"message": "MX_MESSAGE", "outcome": "not_recorded"})["outcome"] == "not_recorded"
fact = ship["project"]({"code": "MX_MESSAGE", "body_bytes": 11, "verdicts": {"spam": "GRAY", "dkim": "free text"}})
assert fact["verdicts"] == {"spam": "GRAY"} and fact["body_bytes"] == 11

assert ship["project"]({"message":"MX_MESSAGE","outcome":"too large"})["outcome"] == "too large"
assert ship["project"]({"message":"MX_SPAM_SCAN_UNFINISHED"})["code"] == "MX_SPAM_SCAN_UNFINISHED"
assert ship["project"]({"message":"MX_SPAM_NOT_SCANNED","id":"probe"}) is None

def scanner_probe_isolated(ipv4, ipv6):
    def open_socket(family, kind):
        assert kind == socket.SOCK_STREAM
        outcome, address = {socket.AF_INET: (ipv4, "169.254.169.254"),
                            socket.AF_INET6: (ipv6, "fd00:ec2::254")}[family]
        if isinstance(outcome, OSError):
            raise outcome
        def connect(endpoint):
            sock.settimeout.assert_called_once_with(2)
            assert endpoint == (address, 80)
            return outcome
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.connect_ex.side_effect = connect
        return sock

    with patch("socket.socket", side_effect=open_socket):
        try:
            runpy.run_path(str(host / "probe.py"))
        except SystemExit as exc:
            assert exc.code, "a failed probe must exit nonzero"
            return False
    return True


for result in (errno.EADDRNOTAVAIL, errno.ENETUNREACH, errno.EAFNOSUPPORT,
               errno.EHOSTUNREACH, errno.ETIMEDOUT, errno.EAGAIN):
    assert scanner_probe_isolated(errno.ETIMEDOUT, result), f"IPv6 must accept {errno.errorcode[result]}"
assert scanner_probe_isolated(errno.ETIMEDOUT, OSError(errno.EAFNOSUPPORT, "no IPv6 sockets")), "IPv6 sockets unavailable"
assert not scanner_probe_isolated(errno.ETIMEDOUT, 0), "a successful IPv6 connection must stop startup"
assert not scanner_probe_isolated(0, errno.ENETUNREACH), "a successful IPv4 connection must stop startup"
for result in (errno.ECONNREFUSED, errno.EACCES):
    assert not scanner_probe_isolated(errno.ETIMEDOUT, result), f"IPv6 must reject {errno.errorcode[result]}"
for result in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT, errno.EACCES):
    assert not scanner_probe_isolated(result, errno.ENETUNREACH), f"IPv4 must reject {errno.errorcode[result]}"

# Only an unsupported IPv6 family may skip socket creation.
for family, result in [(socket.AF_INET, errno.EAFNOSUPPORT), (socket.AF_INET6, errno.EACCES)]:
    failure = OSError(result, "cannot open socket")
    try:
        if family == socket.AF_INET:
            scanner_probe_isolated(failure, errno.ENETUNREACH)
        else:
            scanner_probe_isolated(errno.ETIMEDOUT, failure)
    except OSError as exc:
        assert exc is failure
    else:
        raise AssertionError(f"socket creation unexpectedly accepted {family.name} {errno.errorcode[result]}")

# A rotated journal resumes from the last acknowledged timestamp, rather than getting stuck on a missing cursor.
with tempfile.TemporaryDirectory() as d:
    state = Path(d) / "cursor"
    state.write_text(json.dumps({"cursor": "expired", "micros": 2000000}))
    command = ship["batch"].__globals__
    with patch.dict(command, {"STATE": state}), patch("subprocess.Popen") as spawn:
        proc = spawn.return_value.__enter__.return_value
        proc.stdout = io.BytesIO(b"")
        proc.wait.return_value = 1
        try:
            ship["batch"]("unused")
        except RuntimeError:
            pass
        else:
            raise AssertionError("a failed journal read must retry")
    assert json.loads(state.read_text()) == {"micros": 2000000}

project = ship["project"]
for code in ("MX_SPAM_NOT_SCANNED","MX_SPAM_SCAN_UNFINISHED"):
    assert "mailScan" not in project({"message":code})
    assert project({"message":code,"id":"synthetic"})["mailScan"] is True
assert project({"code":"MX_MESSAGE","verdicts":{"spam":"PROCESSING_FAILED"}})["spamNotScanned"] is True
assert "spamNotScanned" not in project({"code":"MX_MESSAGE","verdicts":{"spam":"GRAY"}})
assert project({"code":"MX_MESSAGE","commit_state":"refused","commit_tries":1})["commitFailed"] is True
legacy_attempt = {"message":"MX_MESSAGE","commit_tries":1,"reason":"commit_timeout"}
assert project(legacy_attempt).get("commitFailed") is True, "legacy commit attempt without a state must signal failure"
for success in ("accepted","recorded","partial"):
    assert "commitFailed" not in project({**legacy_attempt,"commit_state":success})
for tries in (None,0,-1,True,2**32):
    assert "commitFailed" not in project({**legacy_attempt,"commit_tries":tries})

legal = "rcpt/550:unclaimed:written"
illegal = "rcpt/550:db_unavailable:written"
base = {"code":"MX_SESSION","stage":"command","reply_code":221,"reason":"quit","slot":"B","close_reason":"quit",
        "write_state":"written","seq":2,"session_ms":30}
result = project({**base,"reply_counts":{legal:6,illegal:1,"raw address":10}})
assert base.items() <= result.items() and result["reply_counts"] == {legal:6,illegal:1} and "illegal_5xx" not in result
assert "illegal_5xx" not in project({**base,"reply_counts":{"rcpt/550:new_5xx:written":1}})
assert "illegal_5xx" not in project({**base,"reply_counts":{legal:1}})
assert "illegal_5xx" not in project({"code":"MX_MESSAGE","stage":"mail","reply_code":550,"reason":"unclaimed"})
assert "illegal_5xx" not in project({"code":"MX_MESSAGE","stage":"body","reply_code":552,"reason":"size_body"})

boot = "ba"*16
minute = {"at":"2026-11-30T12:43:00Z","closed":True,"messages_ended":2,"replies":{illegal:1}}
probes = {"code":"MX_HOST","boot_id":boot,"slot":"A","seq":12,"ready":False,"clock_error_ms":None,
          "reasons":["commit"],"probe_state":"db_write_failed","probe_age_s":2,"probe_ms":300,
          "budgets":{"rss_bytes":{"used":1000,"limit":None}},"in_flight":{"commits":1},
          "minutes":[minute],"cert_days":-1}
result = project(probes)
assert probes.items() <= result.items() and result["illegal_5xx"] == 1
# Per-slot minute snapshots can overlap and repeat. Report the largest observed minute count, not a sum of samples.
two_minutes = [{"closed":True,"replies":{illegal:9,legal:50}},{"closed":False,"replies":{illegal:8,"mail/550:new_5xx:written":4}}]
assert project({**probes,"minutes":two_minutes})["illegal_5xx"] == 12
assert project({**probes,"minutes":[{"replies":{legal:30,"body/552:size_body:written":10}}]})["illegal_5xx"] == 0
assert "illegal_5xx" not in project({**base,"minutes":two_minutes,"illegal_5xx":12})
assert "boot_id" not in project({**probes,"boot_id":"unlimited text"})
def heartbeat(cid, prior, planned, age):
    fact = dict(probes)
    state = ship["heartbeat"](fact,cid,prior,planned,{"at":100,"clock_error_ms":230,"ack_clock_known":True},100+age)
    return fact,state

first, prior = heartbeat("container",{},None,0)
assert "unplanned_restart" not in first and first["clock_error_ms"] == 230 and first["ack_clock_known"]
prior["boot"] = "old"
assert heartbeat("new",prior,None,50000)[0]["unplanned_restart"] is True
assert heartbeat("new",prior,"container",0)[0]["unplanned_restart"] is False
assert heartbeat("new",prior,"another",50000)[0]["ack_clock_known"] is False

# Actual journald -> projector -> HTTP response -> acknowledged cursor.
with tempfile.TemporaryDirectory() as d:
    state = Path(d)/"cursor"
    row = {"__CURSOR":"ack","__REALTIME_TIMESTAMP":str(time.time_ns()//1000),"MESSAGE":json.dumps(probes),
           "CONTAINER_ID_FULL":"container"}
    with patch.dict(ship["batch"].__globals__, {"STATE":state,"PLANNED":Path(d)/"marker"}), \
         patch("subprocess.Popen") as spawn, patch("urllib.request.urlopen") as send:
        proc = spawn.return_value.__enter__.return_value
        proc.wait.return_value = 0
        msg = {**row,"MESSAGE":json.dumps({"code":"MX_MESSAGE","verdicts":None})}
        proc.stdout = io.BytesIO((json.dumps(msg)+"\n"+json.dumps(row)).encode())
        send.return_value.__enter__.return_value = io.BytesIO(b'{"rejectedLogEventsInfo":{"tooOldLogEventEndIndex":0}}')
        assert ship["batch"]("https://example.invalid/") == 2
        saved = json.loads(state.read_text())
        assert saved["cursor"] == "ack" and saved["gateway"]["boot"] == boot
        payload = json.loads(send.call_args.args[0].data)["logEvents"]
        assert payload[1]["fact"]["minutes"] == [minute]
        message = payload[0]["fact"]
        assert message["verdicts"] is None and message["ack_clock_known"] is False
        proc.stdout = io.BytesIO(json.dumps({**row,"__CURSOR":"retry"}).encode())
        send.side_effect = OSError("transient")
        try:
            ship["batch"]("https://example.invalid/")
        except OSError:
            pass
        else:
            raise AssertionError("retry a transport failure")
        assert json.loads(state.read_text()) == saved

# A byte-limited page is sent in multiple acknowledged batches.
with tempfile.TemporaryDirectory() as d, patch("subprocess.Popen") as spawn:
    state = Path(d)/"cursor"
    with patch.dict(ship["batch"].__globals__, {"STATE":state,"PLANNED":Path(d)/"marker","publish":MagicMock(),"MAX_BATCH":135}):
        proc = spawn.return_value.__enter__.return_value
        proc.wait.return_value = 0
        rows = [json.dumps({"__CURSOR":str(i),"__REALTIME_TIMESTAMP":str(time.time_ns()//1000),
                            "MESSAGE":json.dumps({"message":"MX_DEPENDENCY","working":False})}) for i in range(2)]
        proc.stdout = io.BytesIO("\n".join(rows).encode())
        assert ship["batch"]("unused") == 2 and json.loads(state.read_text())["cursor"] == "1"
        assert [len(call.args[1]) for call in ship["batch"].__globals__["publish"].call_args_list] == [1,1]
        assert "--all" in spawn.call_args.args[0]

# A partial which grows beyond the cap never parses a trailing fragment as a standalone row.
reader = ship["JournalReader"]()
part = {"CONTAINER_PARTIAL_ID":"abc","CONTAINER_PARTIAL_ORDINAL":"1","CONTAINER_PARTIAL_MESSAGE":"true"}
with patch.dict(ship["batch"].__globals__, {"MAX_BATCH":8}):
    assert reader.message({**part,"MESSAGE":"12345678"}) is None
    assert reader.message({**part,"CONTAINER_PARTIAL_ORDINAL":"2","CONTAINER_PARTIAL_LAST":"true","MESSAGE":"9"}) is None, "partial reassembly exceeded byte limit"
    assert reader.loss == {"other":1}, "oversized partial not counted"
    assert reader.message({**part,"MESSAGE":"123"}) is None
    assert reader.message({**part,"CONTAINER_PARTIAL_ORDINAL":"3","CONTAINER_PARTIAL_LAST":"true","MESSAGE":"4"}) is None
    assert reader.loss == {"other":2}, "missing fragment not counted"

# A bad projection or validator-rejected row cannot pin its good neighbours. Loss is
# atomic with the cursor and survives a shipper restart and an unacknowledged OS tick.
with tempfile.TemporaryDirectory() as d, patch("subprocess.Popen") as spawn:
    state = Path(d)/"cursor"
    delivered = []
    def endpoint(url, records):
        if any(r["fact"]["code"] == "MX_STORE_FAILED" for r in records):
            raise urllib.error.HTTPError(url,400,"Bad Request",{},io.BytesIO(b'{"message":"Invalid request body"}'))
        delivered.extend(r["fact"] for r in records)
    # Authorization or throttling can also surface as HTTP 400 through the integration.
    with patch.dict(ship["batch"].__globals__, {"publish":MagicMock(side_effect=urllib.error.HTTPError(
            "unused",400,"Bad Request",{},io.BytesIO(b'{"__type":"ThrottlingException"}')))}):
        try:
            ship["deliver"]("unused", [ship["envelope"](1, {"code":"MX_HOST"})], {})
        except urllib.error.HTTPError:
            pass
        else:
            raise AssertionError("an ambiguous downstream error must retry")
    events = [{"code":"MX_DEPENDENCY"},{"code":"MX_MESSAGE","v":2},{"code":"MX_STORE_FAILED"},
              {"code":"MX_HOST","v":1},{"code":"MX_SESSION","v":1,"id":"probe"},{"code":"MX_DEPENDENCY"}]
    rows = [json.dumps({"__CURSOR":str(i),"__REALTIME_TIMESTAMP":str(time.time_ns()//1000),"MESSAGE":json.dumps(e)}) for i,e in enumerate(events)]
    with patch.dict(ship["batch"].__globals__, {"STATE":state,"PLANNED":Path(d)/"marker","publish":endpoint}):
        proc = spawn.return_value.__enter__.return_value
        proc.wait.return_value = 0
        proc.stdout = io.BytesIO("\n".join(rows).encode())
        assert ship["batch"]("unused") == len(events)
        saved = json.loads(state.read_text())
        assert [f["code"] for f in delivered] == ["MX_DEPENDENCY"]*2, "validator must isolate one bad row"
        assert saved["cursor"] == "5" and saved["projection_loss"] == {"MX_STORE_FAILED":1,"MX_HOST":1,"MX_MESSAGE":1}, "persist losses with cursor"
        with patch.dict(ship["batch"].__globals__, {"publish":MagicMock(side_effect=OSError("transient"))}):
            try:
                ship["publish_sample"]("unused", {"code":"MX_HOST_OS","at":1})
            except OSError:
                pass
            else:
                raise AssertionError("retry OS tick")
        assert json.loads(state.read_text()) == saved
        ship["publish_sample"]("unused", {"code":"MX_HOST_OS","at":2})
        ship["publish_sample"]("unused", {"code":"MX_HOST_OS","at":3})
        assert delivered[-2]["projection_loss"] == saved["projection_loss"] and delivered[-2]["projection_loss_total"] == 3, "OS tick must report per-type losses"
        assert delivered[-1]["projection_loss_total"] == 0 and json.loads(state.read_text())["cursor"] == "5"

# Keep one slot's Docker line open while unrelated records arrive on the other stream.
# The OS tick drains losses before a final fragment exists, including after a replay.
with tempfile.TemporaryDirectory() as d, patch("subprocess.Popen") as spawn:
    state = Path(d)/"cursor"
    proc = spawn.return_value.__enter__.return_value
    proc.wait.return_value = 0
    stamp = str(time.time_ns()//1000)
    def page(reader, rows):
        entries = [{**row,"__CURSOR":str(cursor),"__REALTIME_TIMESTAMP":stamp} for cursor,row in rows]
        proc.stdout = io.BytesIO(b"\n".join(json.dumps(e).encode() for e in entries))
        assert ship["batch"]("unused", reader=reader) == len(entries)
    def tick():
        sample = {"code":"MX_HOST_OS","at":1}
        ship["publish_sample"]("unused", sample)
        return sample["projection_loss"]
    with patch.dict(ship["batch"].__globals__, {"STATE":state, "PLANNED":Path(d)/"marker",
                                               "publish":MagicMock(), "MAX_FRAGMENT_ROWS":3, "MAX_BATCH":8}):
        reader = ship["JournalReader"]()
        opening = [(1,{**part,"MESSAGE":"1234"}), (2,{"PRIORITY":"3","MESSAGE":'{"code":"MX_MESSAGE","v":2}'})]
        page(reader, opening)
        assert tick() == {"MX_MESSAGE":1}, "unfinished fragment must not hold back projection loss"
        assert "cursor" not in json.loads(state.read_text()), "partial-only progress cannot create a delivery cursor"

        # Restart after the tick: the counted prefix is replayed, but not reported twice.
        reader = ship["JournalReader"]()
        page(reader, opening)
        assert tick() == {}, "replayed partial span must not repeat reported losses"
        page(reader, [(3,{"PRIORITY":"3","MESSAGE":"{}"}),(4,{"PRIORITY":"3","MESSAGE":"{}"})])
        assert tick() == {"other":1}, "expire a partial even when only the other stream advances"
        final = {**part,"CONTAINER_PARTIAL_LAST":"true","CONTAINER_PARTIAL_ORDINAL":"2","MESSAGE":"{}"}
        page(reader, [(5,final)])
        assert tick() == {}, "a discarded fragment must not be counted again at LAST"
        assert json.loads(state.read_text()) == {"cursor":"5","micros":int(stamp),"gateway":{}}

        page(reader, [(6,{**part,"MESSAGE":"12345678"}),(7,{**part,"CONTAINER_PARTIAL_ORDINAL":"2","MESSAGE":"9"})])
        assert tick() == {"other":1}, "count an oversized fragment immediately, before LAST"
        assert json.loads(state.read_text())["cursor"] == "5"
        page(reader, [(8,{**part,"CONTAINER_PARTIAL_ORDINAL":"3","MESSAGE":"x"}),(9,{"PRIORITY":"3","MESSAGE":"{}"})])
        page(reader, [(10,{**final,"CONTAINER_PARTIAL_ORDINAL":"4"})])
        assert tick() == {}, "a discarded fragment must not be counted again at expiry or LAST"
        assert json.loads(state.read_text())["cursor"] == "10"

# Two OS ticks trigger one warning; a good tick clears it without an SMTP request.
with patch.object(Path,"read_text",return_value="https://example.invalid/"), patch("time.monotonic",side_effect=range(0,500,31)), \
     patch("time.sleep"), patch.dict(ship["run"].__globals__, {
         "sample":MagicMock(side_effect=[{"clock_error_ms":201},{"clock_error_ms":240},{"clock_error_ms":2}]),
         "publish":MagicMock(), "batch":MagicMock(side_effect=[0,0,StopIteration])}):
    try:
        ship["run"]()
    except StopIteration:
        pass
    values = [call.args[1][0]["fact"] for call in ship["run"].__globals__["publish"].call_args_list]
    assert [v["clock_warning"] for v in values] == [0,1,0]

import sensors
updates = [ship["clock_ticks"](200,1),ship["clock_ticks"](201,0),ship["clock_ticks"](201,1),ship["clock_ticks"](None,1)]
assert updates == [0,1,2,2]
tracking = """Reference ID : A9FEA97B (169.254.169.123)
System time : 0.10 seconds fast of NTP time
Root delay : 0.02 seconds
Root dispersion : 0.03 seconds
Leap status : Normal"""
assert sensors.clock(tracking) == 140
assert sensors.clock(tracking.replace("Normal","Not synchronised")) is None
assert sensors.clock(tracking.replace("A9FEA97B","12345678")) is None
with tempfile.TemporaryDirectory() as d, patch.object(sensors,"process",return_value=Path(d)):
    (Path(d)/"fd").mkdir()
    (Path(d)/"fd/0").touch()
    limits = Path(d)/"limits"
    limits.write_text("Max open files  32768  32768 files\n")
    sensors.startup()
    assert sensors.fd_free() == 32767
    limits.write_text("Max open files  1024  32768 files\n")
    try:
        sensors.startup()
    except SystemExit:
        pass
    else:
        raise AssertionError("effective soft and hard limits required")
with patch.object(Path,"read_text",lambda p: "10" if p.name.endswith("_max") else "3"):
    assert sensors.conntrack_free() == 7
good = "status: NOERROR,\n;; flags: qr rd ra ad; QUERY: 1, ANSWER: 1,"
bogus = "status: SERVFAIL,\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0,"
with patch.object(sensors,"run",side_effect=[good,good.replace(" ad;",";"),bogus,good,bogus,bogus]) as dig:
    assert sensors.dns_good() == 1 and sensors.dns_good() == 0
    assert sensors.dns_bogus() == 1 and sensors.dns_bogus() == 0
    assert dig.call_args_list[0].args[2:4] == (".","DNSKEY")
    assert dig.call_args_list[2].args[2] == "dnssec-failed.org."
    assert dig.call_args_list[3].args[-1] == "+cdflag"
with patch("socket.create_connection") as connect, patch("time.time",return_value=1735689660):
    sock = connect.return_value.__enter__.return_value
    sock.makefile.return_value = io.BytesIO(b"ClamAV 1.4/111/Wed Jan  1 00:00:00 2025\0")
    assert sensors.signatures() == 60
    sock.sendall.assert_called_once_with(b"zVERSION\0")
with patch.object(Path,"read_text",return_value="MemAvailable: 40 kB\nMemTotal: 100 kB"), \
     patch.object(sensors,"run",return_value=tracking), patch.object(sensors,"clock",side_effect=[250,251,None]), \
     patch.object(sensors,"fd_free",return_value=12), patch.object(sensors,"conntrack_free",return_value=13), \
     patch.object(sensors,"dns_good",return_value=1), patch.object(sensors,"dns_bogus",return_value=0), \
     patch.object(sensors,"signatures",return_value=800):
    good_os = sensors.sample()
    assert good_os["ack_clock_known"] and good_os["clock_error_ms"] == 250
    assert not sensors.sample()["ack_clock_known"] and not sensors.sample()["ack_clock_known"]
    assert [good_os[k] for k in ("fd_free","conntrack_free","dnssec_good","dnssec_bogus","signature_age_s")] == [12,13,1,0,800]

# Read the service definitions exactly as systemd will execute them.
def directive(unit, key):
    return [shlex.split(s.split("=",1)[1].lstrip("-")) for s in (host/unit).read_text().splitlines() if s.startswith(key+"=")]
for unit, container in [("mx-gateway.service","mx-gateway"),("mx-scanner@.service","mx-%i")]:
    assert ["/usr/bin/docker","rm","-f",container] in directive(unit,"ExecStartPre")
assert directive("mx-gateway.service","ExecStartPost")[0][-2:] == ["/opt/nightmail/mx-infra/host/sensors.py","check-nofile"]
assert directive("mx-gateway.service","ExecStop")[0][0].endswith("/stop.sh")
gateway = (host/"gateway.sh").read_text()
assert shlex.split(gateway[gateway.index("exec docker run"):])[4:6] == ["--ulimit","nofile=32768:32768"]
# Exercise the launcher's real Docker argv and token payload without Docker, AWS or host file permissions.
with tempfile.TemporaryDirectory() as d:
    tmp = Path(d)
    (tmp/"docker").write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$ARGS"\n')
    (tmp/"docker").chmod(0o755)
    (tmp/"image").write_text("")
    (tmp/"parameter").write_text("/fixture")
    secret = "synthetic-test-only-token-0123456789"
    env = {**os.environ, "PATH":d+":"+os.environ["PATH"], "ARGS":d+"/args", "C":d,"host":"mx.example.test","FIXTURE":secret}
    stubs = """
aws() { printf '%s\\n' "$FIXTURE"; }
ip() { echo 'dev eth0 src 10.84.0.42'; }
git() { echo synthetic; }
chown() { printf '%s' "$1" > "$C/ownership"; }
"""
    subprocess.run(["/bin/bash","-euc",stubs+gateway[gateway.index("umask 077"):].replace("/run/mx-gateway",d)],
                   env=env,check=True)
    args = (tmp/"args").read_text().splitlines()
    assert [args[i+1] for i,v in enumerate(args) if v=="--env-file"] == [d+"/gateway.env"]
    assert args[args.index("--user")+1] == "65532:65532"
    assert "type=bind,src="+d+"/token,dst=/run/mx-token,readonly" in args
    assert "MAILGW_MX_API_TOKEN_FILE=/run/mx-token" in args
    assert secret not in "\n".join(args) and not any(a.startswith("MAILGW_MX_API_TOKEN=") for a in args)
    assert (tmp/"token").read_text() == secret and (tmp/"token").stat().st_mode & 0o777 == 0o440
    assert (tmp/"ownership").read_text() == "0:65532"
    (tmp/"signing-mode").write_text("ed25519")
    def seed_start(seed):
        (tmp/"token").unlink(missing_ok=True)
        return subprocess.run(["/bin/bash","-euc",stubs+gateway[gateway.index("umask 077"):].replace("/run/mx-gateway",d)],
                              env={**env,"FIXTURE":seed}).returncode
    assert seed_start("ab"*32) == 0
    assert "MAILGW_MX_SIGNING_KEY_FILE=/run/mx-token" in (tmp/"args").read_text().splitlines()
    assert seed_start(secret) != 0
    assert seed_start("ab"*32+"\n") != 0
    # Bind the checked registry digest to the Docker invocation (and reject a mismatched config on restart).
    pinned = "registry.example.test/nightmail-inbound-mx@sha256:"+"a"*64
    (tmp/"image").write_text(pinned)
    (tmp/"docker").write_text('#!/bin/sh\nif [ "$1" = image ]; then echo "$IMAGE_METADATA"; else printf "%s\\n" "$@" > "$ARGS"; fi\n')
    launch = stubs+"file_env=MAILGW_MX_API_TOKEN_FILE=/run/mx-token\nip=192.0.2.1\n"+gateway[gateway.index("rev=$(git "):]
    for metadata in ("linux/amd64 synthetic","linux/arm64 wrong","linux/arm64 synthetic"):
        (tmp/"args").unlink(missing_ok=True)
        check = subprocess.run(["/bin/bash","-euc",launch],env={**env,"IMAGE_METADATA":metadata})
        if metadata == "linux/arm64 synthetic":
            assert check.returncode == 0 and (tmp/"args").read_text().splitlines()[-2:] == ["--pull=never",pinned]
        else:
            assert check.returncode != 0 and not (tmp/"args").exists()
    # A scan the gateway won't wait for past ten seconds must end within them; one it waits for gets the longest checks less five seconds (gateway/mailgw/src/mx/checks.rs).
    scan_time = [int(ms) for ms in re.findall(r"CLAMD_CONF_MaxScanTime=(\d+)\b", (host/"scanner.sh").read_text())]
    assert len(scan_time) == 1, "clamd's scan-time limit must be set once"
    slow = [a for a in args if a.startswith("MAILGW_MX_SLOW_SCANS=")]
    assert len(slow) <= 1, "the slow-scan rule must be given at most once"
    if slow == ["MAILGW_MX_SLOW_SCANS=quarantine"]:
        assert scan_time[0] == 30000, "a quarantine wait needs clamd's limit at the longest checks less five seconds"
    else:
        assert slow in ([], ["MAILGW_MX_SLOW_SCANS=defer"]), "only quarantine extends the gateway's scan wait"
        assert 0 < scan_time[0] < 10000, "a deferred scan must end before the gateway stops waiting"
    for source in ("stack.ts","staging.ts"):
        assert "MAILGW_MX_SLOW_SCANS" not in (host.parent/source).read_text(), "gateway.sh must be the only place the slow-scan rule is set"

# Run the firewall installer against command recorders; inspect the effective OUTPUT rules.
net = (host/"network.sh").read_text()
stubs = """
iptables() { if [[ " $* " == *" -C "* ]]; then return 1; fi; echo "$*"; }
ip6tables() { return 0; }
iptables-restore() { cat >/dev/null; }
docker() { echo 'mx-scan false 172.29.84.1'; }
"""
installed = subprocess.check_output(["/bin/bash","-ec",stubs+net],text=True).splitlines()
output = [shlex.split(line) for line in installed if " -I OUTPUT " in line]
assert output == [["-w","-t","filter","-I","OUTPUT","1","-d",ip+"/32","-m","owner","--uid-owner","65532","-j","DROP"]
                  for ip in ("10.84.0.43","10.84.0.107")], "only gateway UID is blocked on both log ENIs"
assert "mx-network.service" in directive("mx-gateway.service","Requires")[0]
assert directive("mx-log-ship.service","User") in ([],[["root"]])

# Run the supported apply entry point with both subprocess operations replaced, including for every rejected flag.
apply = runpy.run_path(str(host.parent/"apply.py"))
with patch("subprocess.run") as up, patch("subprocess.check_output") as preview:
    for flag in ("--target","--target=urn","-t","--exclude","--exclude=urn","--target-dependents",
                 "--exclude-dependents","--replace","--target-replace","--plan","--skip-preview","--"):
        try: apply["main"](["dev",flag])
        except SystemExit: pass
        else: raise AssertionError("apply accepted "+flag)
    up.assert_not_called()
    preview.assert_not_called()
    with patch.dict(os.environ,{"MX_RECOVERY_AUDIT":"0","PULUMI_OPTION_TARGET":"fixture"}):
        apply["main"](["dev"])
        assert up.call_args.args[0] == ["pulumi","up","--stack","dev"]
        assert "PULUMI_OPTION_TARGET" not in up.call_args.kwargs["env"]
    with patch.dict(os.environ,{"MX_RECOVERY_AUDIT":"1"}):
        audit = {"op":"update","urn":"urn:pulumi:dev::nightmail-mx::aws:ssm/document:Document::slot-delivery",
                 "oldState":{"inputs":{"content":"same"}},"newState":{"inputs":{"content":"same","tags":{"MxRecoverySlot":"a","MxRecoveryRelease":"a"*64,
                 "MxRecoveryTime":"2026-01-02T00:00:00Z","MxRecoveryPending":"true"}}}}
        for step in [{**audit,"op":"replace"},{**audit,"urn":"::mx-a"},{**audit,"newState":{"inputs":{**audit["newState"]["inputs"],"content":"changed"}}},
                     {**audit,"newState":{"inputs":{"tags":{"MxRecoverySlot":"a"}}}}, {"op":"same"}]:
            preview.return_value = json.dumps({"steps":[step]}).encode()
            try: apply["main"](["dev"])
            except ValueError: pass
            else: raise AssertionError("audit accepted an unrelated change")
        assert up.call_count == 1
        preview.return_value = json.dumps({"steps":[audit]}).encode()
        apply["main"](["dev"])
        plan = preview.call_args.args[0][-1]
        assert preview.call_args.args[0] == ["pulumi","preview","--stack","dev","--json","--save-plan",plan]
        assert up.call_args.args[0] == ["pulumi","up","--stack","dev","--plan",plan]
        assert up.call_args.kwargs["env"]["MX_RECOVERY_TIME"] == preview.call_args.kwargs["env"]["MX_RECOVERY_TIME"]
setup = (host/"install.sh").read_text()
assert setup.index("docker build") < setup.index("systemctl enable --now mx-scanner@clamd")
assert "server 169.254.169.123 prefer iburst" in setup and "systemctl restart chronyd" in setup
assert "    prefetch: yes" in (host/"unbound.conf").read_text().splitlines()

# Run the real build/start tail and bootstrap marker action twice with systemd and Docker replaced.
# The gateway cannot start synchronously because the certificate has not arrived on either boot.
cloud_init = (host/"cloud-init.sh").read_text()
install_tail = setup[setup.index('image=$(cat "$C/image")'):]
bootstrap_tail = cloud_init.split("bash mx-infra/host/install.sh\n",1)[1].split("\nINSTALL",1)[0]
condition = next(line.split("=!",1)[1] for line in cloud_init.splitlines() if line.startswith("ConditionPathExists=!"))
with tempfile.TemporaryDirectory() as d:
    marker = Path(d)/"installed"
    (Path(d)/"image").write_text("")
    (Path(d)/"gateway.env").write_text("MAILGW_MX_HOSTNAME=mx.example.test\n")
    env = {**os.environ, "C":d, "REV":"synthetic", "TRACE":str(Path(d)/"calls")}
    commands = """
docker() { echo "$1" >> "$TRACE"; }
systemctl() {
  case "$*" in
    *mx-gateway.service*) echo "gateway" >> "$TRACE"; [[ " $* " == *" --no-block "* ]];;
    *) return 0;;
  esac
}
"""
    for _ in range(2):
        if not marker.exists():  # systemd evaluates the actual ConditionPathExists from the bootstrap unit.
            run = subprocess.run(["/bin/bash","-ec",commands+install_tail+bootstrap_tail.replace(condition,str(marker))],env=env)
            assert run.returncode == 0, "missing TLS must not retry the bootstrap build"
    assert marker.is_file() and (Path(d)/"calls").read_text().splitlines() == ["build","gateway"]

with tempfile.TemporaryDirectory() as d:
    marker = Path(d)/"marker"
    script = (host/"stop.sh").read_text().replace("/var/lib/nightmail-mx/planned-stop",str(marker))
    docker = Path(d)/"docker"
    docker.write_text('#!/bin/sh\ncase "$1" in inspect) echo "$CONTAINER";; stop) test "$*" = "stop --time 110 mx-gateway";; *) exit 1;; esac\n')
    docker.chmod(0o755)
    for cid in ("","ac"*32):
        subprocess.run(["/bin/bash","-c",script],env={**os.environ,"PATH":d,"CONTAINER":cid},check=True)
        assert (marker.read_text().strip() if marker.exists() else "") == cid

# Exercise the deployed delivery command with SMTP and route discovery replaced, including the final reply.
with patch.object(sys,"argv",["delivery.py","mx.example.org","drill@example.org","prove"]), \
     patch("subprocess.check_output",side_effect=lambda argv,**_: b"fixture-boot" if argv[0]=="docker" else "1.1.1.1 via 10.0.0.1 src 10.0.0.42"), patch.object(smtplib,"SMTP") as client, patch("http.client.HTTPConnection") as http:
    reply=http.return_value.getresponse.return_value
    reply.status=200
    reply.read.return_value=b'{"ready":true,"config_fresh":true,"probe_state":"ok","probe_age_s":1}'
    smtp = client.return_value.__enter__.return_value
    smtp.connect.return_value, smtp.mail.return_value, smtp.rcpt.return_value = (220,b""),(250,b""),(250,b"")
    smtp.data.side_effect = [(250,b""),(451,b"")]
    runpy.run_path(str(host/"delivery.py"))
    for field, bad in [("ready", False), ("config_fresh",False), ("probe_state","failed"), ("probe_age_s",30)]:
        good=reply.read.return_value
        reply.read.return_value=json.dumps({**json.loads(good),field:bad}).encode()
        try:
            runpy.run_path(str(host/"delivery.py"))
            raise AssertionError("direct proof needs fresh config and recording")
        except RuntimeError:
            pass
        reply.read.return_value=good
    smtp.connect.assert_called_once_with("10.0.0.42",25)
    assert smtp._host == "mx.example.org" and smtp.starttls.call_args.kwargs["context"].check_hostname
    assert b"\r\n\r\n" in smtp.data.call_args.args[0]
    try:
        runpy.run_path(str(host/"delivery.py"))
    except RuntimeError:
        pass
    else:
        raise AssertionError("a delivery receipt requires final 250")
# Exercise the actual outside sender, signed hook and inbox reconciliation against local doubles.
import base64
import hashlib
import hmac
probe=runpy.run_path(str(host.parent/"canary/probe.py"))
synthetic_key=bytes(range(32))
with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{
        "CANARY_DB":d+"/evidence", "CANARY_FROM":"drill@sender.example", "CANARY_TO":"probe@inbox.example",
        "CANARY_ENTRY":"mx.example", "CANARY_SOURCE_IP":"192.0.2.10", "CANARY_API":"https://api.example",
        "CANARY_INBOX":"fixture", "CANARY_WEBHOOK_SECRET":"whsec_"+base64.b64encode(synthetic_key).decode(),
        "CANARY_READ_KEY":"fixture", "CANARY_EIPS":"192.0.2.1,192.0.2.2",
        "CANARY_WARN_URL":"https://warn.example", "CANARY_PAGE_URL":"https://page.example", "CANARY_HEARTBEAT_URL":"https://heartbeat.example"}):
    probe["initialize"]()
    with patch.object(smtplib,"SMTP") as client:
        smtp=client.return_value.__enter__.return_value
        for cmd,code in [("connect",220),("ehlo",250),("mail",250),("rcpt",250),("docmd",354),("getreply",250)]:
            getattr(smtp,cmd).return_value=(code,b"")
        first_period=int(time.time()//300)
        nonce=probe["deliver"](first_period-1,"192.0.2.1")
        smtp.connect.assert_called_once_with("192.0.2.1",25)
        assert smtp._host=="mx.example" and smtp.starttls.call_args.kwargs["context"].check_hostname
        raw=smtp.send.call_args.args[0]
        assert raw.endswith(b"\r\n.\r\n")
        wire=raw[:-3].decode()
    hop="Received: from sender.example ([192.0.2.10])\r\n\tby mx.example with ESMTPS id mx-01;\r\n\tMon, 09 Nov 2026 08:04:05 +0000\r\n"
    subject="MX canary "+nonce
    email={"id":"msg-fixture","subject":subject,"messageId":"<"+nonce+"@sender.example>",
           "recipient":"probe@inbox.example","envelopeRecipients":["probe@inbox.example"],"parsedData":{"raw":hop+wire}}
    def receive(event):
        body=json.dumps({"event":"email.received","email":email}).encode()
        ts=str(int(time.time()))
        sig=hmac.digest(synthetic_key,(event+"."+ts+".").encode()+body,"sha256")
        headers={"webhook-id":event,"webhook-timestamp":ts,"webhook-signature":"v1,"+base64.b64encode(sig).decode()}
        assert probe["hook"](headers,body+b" ")==403
        return probe["hook"](headers,body)
    assert receive("event1")==receive("event1")==204
    detail={"id":"msg-fixture","subject":subject,"text":nonce,"simulated":False,"junk":False,"held":None,
            "processingMs":4,"toCount":1,"to":[{"address":email["recipient"]}]}
    def api(url,headers):
        assert headers=={"Authorization":"Bearer fixture"} and url.startswith("https://api.example/v1/inboxes/fixture/messages")
        return json.dumps({"hasMore":False,"data":[detail]} if "?" in url else detail)
    with patch.dict(probe["reconcile"].__globals__,{"https":api}):
        assert probe["reconcile"](nonce)
        detail["processingMs"]=None
        try: probe["reconcile"](nonce)
        except ValueError: pass
        else: raise AssertionError("A visible message needs receipt evidence")
    email["parsedData"]["raw"]+="wrong bytes"
    assert receive("event2")==204
    with probe["store"]() as db:
        assert db.execute("SELECT valid FROM hooks ORDER BY event").fetchall()==[(1,),(0,)]
    # One failed round warns; two consecutive failures page. The first recovery clears both routes.
    urls=[]
    def fail_send(period,address):
        raise OSError("fixture")
    with patch.dict(probe["round_once"].__globals__,{"https":urls.append,"deliver":fail_send}):
        for offset,page in [(0,False),(1,True),(3,True)]:
            with patch.object(time,"time",return_value=(first_period+offset)*300):
                assert not probe["round_once"]()
            assert sorted(urls)==sorted(["https://warn.example/fail","https://page.example"+("/fail" if page else ""),"https://heartbeat.example"])
            urls.clear()
    # A new, late duplicate causes one failed round; the next two-address success clears it.
    def accept(period,address):
        token=f"{period}:{address}"
        with probe["store"]() as db:
            db.execute("INSERT INTO probes(period,address,nonce,hash,started,accepted) VALUES(?,?,?,?,?,?)",
                       (period,address,token,"fixture",time.time(),time.time()))
        return token
    with patch.dict(probe["round_once"].__globals__,{"https":urls.append,"deliver":accept,"reconcile":lambda token:True}):
        for offset,ok in [(4,True),(5,False),(6,True)]:
            with patch.object(time,"time",return_value=(first_period+offset)*300):
                if offset==5:
                    assert receive("late-duplicate")==204
                assert probe["round_once"]() is ok
            assert sorted(urls)==sorted(["https://warn.example"+("" if ok else "/fail"),"https://page.example","https://heartbeat.example"])
            urls.clear()
print("Host startup, slot delivery, heartbeat projection, cursor recovery and OS sensors passed")
