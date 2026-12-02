"""Outside MX probe. One fixed sender and mailbox. The HTTPS proxy exposes only POST /hook."""
import base64
import concurrent.futures
import contextlib
import email.utils
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, urlsplit

env = os.environ
def digest(data):
    return hashlib.sha256(data).hexdigest()

@contextlib.contextmanager
def store():
    with contextlib.closing(sqlite3.connect(env["CANARY_DB"], timeout=5)) as db, db:
        yield db

def initialize():
    with store() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("""CREATE TABLE IF NOT EXISTS probes (
          period INTEGER, address TEXT, nonce TEXT PRIMARY KEY, hash TEXT NOT NULL,
          started REAL, accepted REAL, data_ms INTEGER, inbox REAL, processing_ms INTEGER,
          UNIQUE(period,address))""")
        db.execute("""CREATE TABLE IF NOT EXISTS hooks (
          event TEXT PRIMARY KEY, nonce TEXT, message TEXT, valid INTEGER, arrived REAL)""")
        db.execute("CREATE INDEX IF NOT EXISTS hook_nonce ON hooks(nonce)")
        db.execute("CREATE TABLE IF NOT EXISTS reported_duplicates(event TEXT PRIMARY KEY)")
        db.execute("CREATE TABLE IF NOT EXISTS rounds(period INTEGER PRIMARY KEY, ok INTEGER)")

def https(url, headers=None):
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.fragment:
        raise ValueError("expected HTTPS endpoint")
    conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=5)
    try:
        conn.request("GET", (parts.path or "/")+("?"+parts.query if parts.query else ""), headers=headers or {})
        reply = conn.getresponse()
        if reply.status != 200:
            raise ValueError("HTTP request refused")
        return reply.read(65537)
    finally:
        conn.close()

def hook(headers, raw):
    event, ts = headers.get("webhook-id",""), headers.get("webhook-timestamp","")
    if not (0 < len(event) <= 160 and re.fullmatch(r"[0-9]{10}",ts) and abs(time.time()-int(ts)) <= 300):
        return 403
    secret = env["CANARY_WEBHOOK_SECRET"]
    if not secret.startswith("whsec_"):
        raise ValueError("invalid webhook secret")
    key = base64.b64decode(secret[6:],validate=True)
    if len(key)!=32:
        raise ValueError("invalid webhook key length")
    signature = base64.b64encode(hmac.digest(key,(event+"."+ts+".").encode()+raw,"sha256")).decode()
    if not any(hmac.compare_digest("v1,"+signature,item) for item in headers.get("webhook-signature","").split()):
        return 403
    data=json.loads(raw)
    if data.get("event")!="email.received":
        return 204
    msg=data["email"]
    match=re.fullmatch(r"MX canary ([a-f0-9]{32})",msg["subject"])
    if not match:
        return 204
    nonce=match[1]
    with store() as db:
        expected=db.execute("SELECT hash FROM probes WHERE nonce=?",(nonce,)).fetchone()
        if not expected:
            return 204
        # The only bytes added by our MX are its Received field (including its folded lines).
        received=re.match(r"Received: from [^\r\n]+ \(\[([^\]]+)\]\)\r\n\tby ([^ ]+) with ESMTPS id mx-[A-Z0-9]+;\r\n\t[^\r\n]+\r\n",msg["parsedData"].get("raw") or "")
        valid=bool(received and received[1]==env["CANARY_SOURCE_IP"] and received[2]==env["CANARY_ENTRY"]
                   and digest(msg["parsedData"]["raw"][received.end():].encode())==expected[0]
                   and msg["recipient"]==env["CANARY_TO"] and msg["envelopeRecipients"]==[env["CANARY_TO"]]
                   and msg["messageId"]=="<"+nonce+"@"+env["CANARY_FROM"].split("@")[1]+">")
        db.execute("INSERT OR IGNORE INTO hooks VALUES(?,?,?,?,?)",(event,nonce,msg["id"],int(valid),time.time()))
    return 204

class Receiver(BaseHTTPRequestHandler):
    timeout=5
    def do_POST(self):
        if self.path!="/hook":
            return self.send_error(404)
        try:
            size=int(self.headers["Content-Length"])
            if not 0<size<=65536:
                return self.send_error(413)
            self.connection.settimeout(5)
            status=hook(self.headers,self.rfile.read(size))
        except (TypeError,ValueError,KeyError):
            status=400
        self.send_response(status)
        self.end_headers()
    def log_message(self,*_):
        pass

def deliver(period,address):
    nonce=secrets.token_hex(16)
    sender,recipient=env["CANARY_FROM"],env["CANARY_TO"]
    for mailbox in (sender,recipient):
        if not re.fullmatch(r"[\w.+-]+@[\w.-]+",mailbox,re.ASCII):
            raise ValueError("invalid synthetic mailbox")
    entry=env["CANARY_ENTRY"]
    message=(f"From: {sender}\r\nTo: {recipient}\r\nDate: {email.utils.formatdate(usegmt=True)}\r\n"
             f"Subject: MX canary {nonce}\r\nMessage-ID: <{nonce}@{sender.split('@')[1]}>\r\n\r\n{nonce}\r\n").encode("ascii")
    with store() as db:
        db.execute("INSERT INTO probes(period,address,nonce,hash,started) VALUES(?,?,?,?,?)",
                   (period,address,nonce,digest(message),time.time()))
    # One attempt per EIP per period. An ambiguous final reply must not cause a duplicate submission.
    with smtplib.SMTP(local_hostname=sender.split("@")[1],timeout=20) as smtp:
        def expect(reply, code, stage):
            if reply[0]!=code:
                raise smtplib.SMTPResponseException(reply[0],stage)
        expect(smtp.connect(address,25),220,"greeting")
        smtp._host=entry  # SNI and certificate verification use the entry name, not the pinned address.
        smtp.starttls(context=ssl.create_default_context())
        expect(smtp.ehlo(),250,"EHLO")
        expect(smtp.mail(sender),250,"MAIL")
        expect(smtp.rcpt(recipient),250,"RCPT")
        # Time after the DATA body and dot have been sent, excluding the wait for 354.
        expect(smtp.docmd("DATA"),354,"DATA")
        smtp.send(message+b".\r\n")
        at=time.monotonic()
        expect(smtp.getreply(),250,"final reply")
        elapsed=round(1000*(time.monotonic()-at))
        with store() as db:
            db.execute("UPDATE probes SET accepted=?,data_ms=? WHERE nonce=?",(time.time(),elapsed,nonce))
    return nonce

def reconcile(nonce):
    url=env["CANARY_API"].rstrip("/")+"/v1/inboxes/"+quote(env["CANARY_INBOX"],safe="")+"/messages"
    bearer={"Authorization":"Bearer "+env["CANARY_READ_KEY"]}
    matches=json.loads(https(url+"?limit=2&subjectContains="+nonce,bearer))
    if not matches["data"]:
        return False
    if matches["hasMore"] or len(matches["data"])!=1:
        raise ValueError("unexpected inbox count")
    message=matches["data"][0]["id"]
    detail=json.loads(https(url+"/"+quote(message,safe=""),bearer))
    # processingMs is populated from mail_receipts only. A simulated or merely visible message is insufficient.
    if not (detail["id"]==message and detail["subject"]=="MX canary "+nonce and detail["text"].strip()==nonce
            and not detail["simulated"] and not detail["junk"] and detail["held"] is None
            and type(detail["processingMs"]) is int and detail["toCount"]==1 and detail["to"][0]["address"]==env["CANARY_TO"]):
        raise ValueError("inbox or receipt mismatch")
    with store() as db:
        db.execute("UPDATE probes SET inbox=COALESCE(inbox,?),processing_ms=? WHERE nonce=?",(time.time(),detail["processingMs"],nonce))
        rows=db.execute("SELECT message,valid FROM hooks WHERE nonce=?",(nonce,)).fetchall()
    if not rows:
        return False
    if rows!=[(message,1)]:
        raise ValueError("unexpected webhook count or content")
    return True

def round_once():
    period=int(time.time()//300)
    addresses=[str(ipaddress.IPv4Address(s)) for s in env["CANARY_EIPS"].split(",")]
    if len(addresses)!=2 or addresses[0]==addresses[1]:
        raise ValueError("two distinct entry addresses required")
    with store() as db:
        if not db.execute("INSERT OR IGNORE INTO rounds VALUES(?,NULL)",(period,)).rowcount:
            raise RuntimeError("round already started")
    cutoff=time.monotonic()+190
    ok=True
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as threads:
        attempts=[threads.submit(deliver,period,address) for address in addresses]
        pending=set()
        for address,job in zip(addresses,attempts):
            try: pending.add(job.result())
            except (OSError,ValueError,http.client.HTTPException) as error:
                ok=False
                # Never print SMTP reply text or callback URLs; the numeric reply is enough to identify a deferral.
                print(json.dumps({"address":address,"stage":"smtp","error":type(error).__name__,
                                  "reply":getattr(error,"smtp_code",None)}),flush=True)
    with store() as db:
        pending.update(row[0] for row in db.execute("SELECT nonce FROM probes WHERE period=? AND accepted IS NOT NULL",(period,)))
    while pending and time.monotonic()<cutoff:
        for nonce in pending.copy():
            try:
                if reconcile(nonce): pending.remove(nonce)
            except (OSError,ValueError,KeyError,http.client.HTTPException):
                # The inbox read may temporarily lag the signed delivery.
                continue
        if pending: time.sleep(2)
    with store() as db:
        # Charge each extra webhook event to one round, even if it arrives long after its message.
        duplicates=db.execute("""INSERT OR IGNORE INTO reported_duplicates(event)
          SELECT h.event FROM hooks h WHERE EXISTS (
            SELECT 1 FROM hooks first WHERE first.nonce=h.nonce AND first.rowid<h.rowid)""").rowcount
        evidence=db.execute("""SELECT address, data_ms, processing_ms, round((inbox-started)*1000),
          round(((SELECT min(arrived) FROM hooks WHERE hooks.nonce=probes.nonce)-started)*1000)
          FROM probes WHERE period=? ORDER BY address""",(period,)).fetchall()
        ok=bool(ok and not pending and not duplicates and len(evidence)==2)
        db.execute("UPDATE rounds SET ok=? WHERE period=?",(int(ok),period))
        prior=db.execute("SELECT period,ok FROM rounds WHERE period<? ORDER BY period DESC LIMIT 1",(period,)).fetchone()
        db.execute("DELETE FROM hooks WHERE arrived<?",((period-2016)*300,))
        db.execute("DELETE FROM reported_duplicates WHERE event NOT IN (SELECT event FROM hooks)")
        db.execute("DELETE FROM probes WHERE period<?",(period-2016,))
        db.execute("DELETE FROM rounds WHERE period<?",(period-2016,))
    print(json.dumps({"round":period,"ok":ok,"eips":[dict(zip(("address","data_ms","processing_ms","outside_inbox_ms","outside_hook_ms"),row)) for row in evidence],"unreconciled":len(pending),"duplicates":duplicates}),flush=True)
    # Healthchecks-compatible checks: immediate /fail or recovery ping. Independent heartbeat covers process/host loss.
    alerts = [env["CANARY_WARN_URL"]+("" if ok else "/fail"),
              env["CANARY_PAGE_URL"]+("/fail" if not ok and prior is not None and prior!=(period-1,1) else ""),
              env["CANARY_HEARTBEAT_URL"]]
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as threads:
        list(threads.map(https, alerts))
    return ok

if __name__=="__main__":
    os.umask(0o077)
    initialize()
    if sys.argv[1:]==["receive"]:
        HTTPServer(("127.0.0.1",8786),Receiver).serve_forever()
    elif sys.argv[1:]==["round"]:
        sys.exit(0 if round_once() else 1)
    else:
        sys.exit("usage: probe.py receive|round")
