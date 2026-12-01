"""Offline executable checks of the actual host helpers; no Docker, DNS request, IMDS connection or AWS SDK call."""
import errno
import io
import json
import os
import subprocess
import shlex
import smtplib
import sys
import time
import tempfile
import runpy
from pathlib import Path
from unittest.mock import MagicMock, patch

host = Path(__file__).parent / "host"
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

for results, blocked in [([errno.ETIMEDOUT, errno.ENETUNREACH], True), ([0], False),
                          ([errno.ETIMEDOUT, 0], False), ([errno.EACCES], False)]:
    conn = MagicMock()
    conn.__enter__.return_value.connect_ex.side_effect = results
    with patch("socket.socket", return_value=conn):
        try:
            runpy.run_path(str(host / "probe.py"))
        except SystemExit:
            assert not blocked
        else:
            assert blocked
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
assert "commitFailed" not in project({"code":"MX_MESSAGE","commit_state":"recorded","commit_tries":1})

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

# A byte-limited batch leaves the first unsent cursor for the following read.
with tempfile.TemporaryDirectory() as d, patch("subprocess.Popen") as spawn:
    state = Path(d)/"cursor"
    with patch.dict(ship["batch"].__globals__, {"STATE":state,"PLANNED":Path(d)/"marker","publish":MagicMock(),"MAX_BATCH":135}):
        proc = spawn.return_value.__enter__.return_value
        proc.wait.return_value = 0
        rows = [json.dumps({"__CURSOR":str(i),"__REALTIME_TIMESTAMP":str(time.time_ns()//1000),
                            "MESSAGE":json.dumps({"message":"MX_DEPENDENCY","working":False})}) for i in range(2)]
        proc.stdout = io.BytesIO("\n".join(rows).encode())
        assert ship["batch"]("unused") == 1 and json.loads(state.read_text())["cursor"] == "0"
        proc.stdout = io.BytesIO(rows[1].encode())
        assert ship["batch"]("unused") == 1 and json.loads(state.read_text())["cursor"] == "1"
        assert "--all" in spawn.call_args.args[0]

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
    (tmp/"parameter").write_text("/fixture")
    secret = "synthetic-test-only-token-0123456789"
    env = {**os.environ, "PATH":d+":"+os.environ["PATH"], "ARGS":d+"/args", "C":d,"FIXTURE":secret}
    stubs = """
aws() { printf '%s' "$FIXTURE"; }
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
install_tail = setup[setup.index("DOCKER_BUILDKIT="):]
bootstrap_tail = cloud_init.split("bash mx-infra/host/install.sh\n",1)[1].split("\nINSTALL",1)[0]
condition = next(line.split("=!",1)[1] for line in cloud_init.splitlines() if line.startswith("ConditionPathExists=!"))
with tempfile.TemporaryDirectory() as d:
    marker = Path(d)/"installed"
    env = {**os.environ, "REV":"synthetic", "TRACE":str(Path(d)/"calls")}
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
with patch.object(sys,"argv",["delivery.py","mx.example.org","drill@example.org"]), \
     patch("subprocess.check_output",return_value="1.1.1.1 via 10.0.0.1 src 10.0.0.42"), patch.object(smtplib,"SMTP") as client:
    smtp = client.return_value.__enter__.return_value
    smtp.connect.return_value, smtp.mail.return_value, smtp.rcpt.return_value = (220,b""),(250,b""),(250,b"")
    smtp.data.side_effect = [(250,b""),(451,b"")]
    runpy.run_path(str(host/"delivery.py"))
    smtp.connect.assert_called_once_with("10.0.0.42",25)
    assert smtp._host == "mx.example.org" and smtp.starttls.call_args.kwargs["context"].check_hostname
    assert b"\r\n\r\n" in smtp.data.call_args.args[0]
    try:
        runpy.run_path(str(host/"delivery.py"))
    except RuntimeError:
        pass
    else:
        raise AssertionError("a delivery receipt requires final 250")
print("Host startup, slot delivery, heartbeat projection, cursor recovery and OS sensors passed")
