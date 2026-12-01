"""Forward exact gateway minute snapshots from the two private log groups to the API's signed topic."""
import base64
import gzip
import json
import os

import boto3
from record_model import journal_model, project_value

HOST_FIELDS = ("ready", "reasons", "final", "probe_state", "probe_age_s", "probe_ms", "budgets", "in_flight",
               "minutes_lost", "clock_steps_back", "uptime_s", "clock_error_ms", "config_version", "config_age_s", "cert_days")


def handler(event, context):
    batch = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
    if batch["messageType"] != "DATA_MESSAGE":
        return
    slot = json.loads(os.environ["GROUPS"])[batch["logGroup"]]
    sns = boto3.client("sns")
    for entry in batch["logEvents"]:
        row = json.loads(entry["message"])
        if row.get("code") != "MX_HOST" or row.get("v") != 1 or "timestamp" not in row:
            continue  # The pre-F1 projection has no sample time; it cannot establish freshness.
        record = project_value(row, journal_model("MX_HOST", row))
        host = {key: record[key] for key in HOST_FIELDS}
        if host["clock_error_ms"] is None:
            host["clock_error_ms"] = row.get("os_clock_error_ms")
        report = {"v": 1, "code": "MX_HOST_MINUTES", "slot": slot, "boot_id": record["boot_id"],
                  "seq": record["seq"], "at": record["timestamp"], "host": host}
        minutes = [minute for minute in record["minutes"] if minute["at"] is not None]
        if not minutes:
            continue
        def encode(buckets):
            return json.dumps({**report, "minutes": buckets}, separators=(",", ":"))
        # Keep the complete heartbeat together when possible. JSON uses ASCII escapes, so its length is bytes.
        full = encode(minutes)
        messages = [full] if len(full) <= 256 * 1024 else (encode([minute]) for minute in minutes)
        for message in messages:
            sns.publish(TopicArn=os.environ["TOPIC"], Message=message)
