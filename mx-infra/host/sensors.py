"""Host-only sensors. A failed control is unknown/bad, never a reason for the SMTP path to wait."""
import datetime
import math
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time

LIMIT = 32768

def run(*cmd):
    return subprocess.check_output(cmd, text=True, timeout=4, stderr=subprocess.DEVNULL).strip()

def process():
    pid = int(run("docker","inspect","-f","{{.State.Pid}}","mx-gateway"))
    if pid <= 1: raise ValueError("gateway not running")
    return Path("/proc") / str(pid)

def nofile(proc):
    row = re.search(r"^Max open files\s+(\d+)\s+(\d+)", (proc/"limits").read_text(), re.M)
    if not row: raise ValueError("cannot read gateway limit")
    return tuple(map(int, row.groups()))

def startup():
    # The foreground Docker client may still be creating the container. Verify the actual mailgw PID.
    for _ in range(40):
        try:
            if nofile(process()) != (LIMIT, LIMIT): raise SystemExit("gateway nofile does not match the configured limit")
            return
        except (OSError, subprocess.SubprocessError, ValueError):
            time.sleep(0.25)
    raise SystemExit("could not verify effective gateway nofile")

def clock(tracking):
    rows = dict((a.strip(),b.strip()) for line in tracking.splitlines() for a,sep,b in [line.partition(":")] if sep)
    if rows.get("Leap status") != "Normal" or rows.get("Reference ID","").split()[:1] != ["A9FEA97B"]:
        return None
    # Bound UTC uncertainty: chrony's residual system correction plus half the root delay and root dispersion.
    offset, delay, dispersion = [float(rows[k].split()[0]) for k in ("System time","Root delay","Root dispersion")]
    error = 1000*(abs(offset) + max(0,delay)/2 + dispersion)
    return math.ceil(error) if math.isfinite(error) and dispersion >= 0 else None

def dns(name, bypass=False):
    result = run("dig","@127.0.0.1",name,"DNSKEY" if name == "." else "A","+dnssec","+time=2","+tries=1",
                 "+cdflag" if bypass else "+nocdflag")
    has_answer = re.search(r"ANSWER:\s*[1-9][0-9]*,",result) is not None
    return ("status: NOERROR," in result and has_answer, bool(re.search(r"flags:[^;]*\bad\b", result)),
            "status: SERVFAIL," in result)

def dns_good():
    answer, ad, _ = dns(".")
    return int(answer and ad)

def dns_bogus():
    # SERVFAIL alone would also pass during a network outage. Require positive data when validation is bypassed.
    return int(dns("dnssec-failed.org.")[2] and dns("dnssec-failed.org.",True)[0])

def signatures():
    # VERSION is the database clamd actually has loaded, not the mtime of a downloaded but unused file.
    with socket.create_connection(("127.0.0.1",3310), timeout=2) as sock:
        sock.sendall(b"zVERSION\0")
        data = sock.makefile("rb").read(256).rstrip(b"\x00\r\n").decode("ascii")
    stamp = datetime.datetime.strptime(data.split("/")[2], "%a %b %d %H:%M:%S %Y").replace(tzinfo=datetime.timezone.utc)
    age = int(time.time()-stamp.timestamp())
    return age if age >= 0 else None

def maybe(f):
    try: return f()
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError, OverflowError): return None

def fd_free():
    proc = process()
    return max(0,nofile(proc)[0]-sum(1 for _ in (proc/"fd").iterdir()))

def conntrack_free():
    base = Path("/proc/sys/net/netfilter")
    return max(0,int((base/"nf_conntrack_max").read_text())-int((base/"nf_conntrack_count").read_text()))

def sample():
    mem = {k.rstrip(":"):int(n) for k,n,*_ in (line.split() for line in Path("/proc/meminfo").read_text().splitlines())}
    disk = shutil.disk_usage("/")
    error = maybe(lambda: clock(run("chronyc","-n","tracking")))
    return {"message":"MX_HOST_OS", "code":"MX_HOST_OS", "memoryPct":round(100*(1-mem["MemAvailable"]/mem["MemTotal"]),2),
            "diskPct":round(100*disk.used/disk.total,2), "clock_error_ms":error, "ack_clock_known":error is not None and error <= 250,
            "fd_free":maybe(fd_free), "conntrack_free":maybe(conntrack_free), "dnssec_good":maybe(dns_good),
            "dnssec_bogus":maybe(dns_bogus), "signature_age_s":maybe(signatures)}

if __name__ == "__main__" and sys.argv[1:] == ["check-nofile"]:
    startup()
