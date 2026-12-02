# Embedded in a content-addressed SSM document. Run only on explicit authorization for this synthetic mailbox.
import hashlib
import http.client
import json
import smtplib
import ssl
import subprocess
import sys
from email.policy import SMTP
from email.message import EmailMessage
from email.utils import make_msgid

entry, recipient, mode = sys.argv[1:]
if mode not in ("peer","prove","check"):
    raise ValueError("unknown proof mode")
route = subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True).split()
target = route[route.index("src")+1]
def ready():
    def process():
        # Container ID changes on replacement and StartedAt changes on restart of the same container.
        value=subprocess.check_output(["docker","inspect","-f","{{.Id}} {{.State.StartedAt}}","mx-gateway"])
        return hashlib.sha256(value).hexdigest()
    before=process()
    conn = http.client.HTTPConnection(target, 8080, timeout=3)
    try:
        conn.request("GET", "/health")
        reply = conn.getresponse()
        state = json.loads(reply.read(2048))
        if not (reply.status == 200 and state.get("ready") is True and state.get("config_fresh") is True
                and state.get("probe_state") == "ok"
                and type(state.get("probe_age_s")) is int and 0 <= state["probe_age_s"] < 30):
            raise RuntimeError("local recording is not ready")
    finally:
        conn.close()
    if process()!=before:
        raise RuntimeError("gateway changed during readiness check")
    return before

boot = ready() if mode!="peer" else None
if mode=="check":
    print("slot ready "+boot)
    sys.exit(0)
message = EmailMessage(policy=SMTP)
message["Subject"] = "Nightmail MX slot verification"
message["From"] = "postmaster@"+entry
message["To"] = recipient
message["Message-ID"] = make_msgid(domain=entry)
message.set_content("Synthetic delivery to the named slot.")
with smtplib.SMTP(timeout=45) as smtp:
    if smtp.connect(target, 25)[0] != 220:
        raise RuntimeError("private listener is not ready")
    # Connect to this host's private listener; use the public entry name only for SNI/certificate verification.
    smtp._host = entry
    smtp.starttls(context=ssl.create_default_context())
    smtp.ehlo()
    if smtp.mail("")[0] != 250 or smtp.rcpt(recipient)[0] != 250 or smtp.data(message.as_bytes())[0] != 250:
        raise RuntimeError("synthetic delivery did not receive final acceptance")
if mode=="prove":
    if ready()!=boot:
        raise RuntimeError("gateway changed during direct delivery")
    print("slot delivery accepted "+boot)
else:
    print("slot delivery accepted")
