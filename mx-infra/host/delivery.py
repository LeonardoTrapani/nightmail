# Embedded in a content-addressed SSM document. Run only on explicit authorization for this synthetic mailbox.
import smtplib
import ssl
import subprocess
import sys
from email.policy import SMTP
from email.message import EmailMessage
from email.utils import make_msgid

entry, recipient = sys.argv[1:]
route = subprocess.check_output(["ip", "-4", "route", "get", "1.1.1.1"], text=True).split()
target = route[route.index("src")+1]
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
print("slot delivery accepted")
