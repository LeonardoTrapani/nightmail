#!/usr/bin/env python3
"""The only supported way to update an MX stack: always operate on the full stack."""
import datetime
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile


def audit_changes(preview):
    recorded = False
    for step in preview["steps"]:
        if step["op"] == "same":
            continue
        if step["op"] != "update" or not step["urn"].endswith("::aws:ssm/document:Document::slot-delivery"):
            raise ValueError("Audit preview contains a change outside slot-delivery")
        old, new = (dict(step[key]["inputs"]) for key in ("oldState", "newState"))
        before, after = (dict(inputs.pop("tags", {})) for inputs in (old, new))
        if after.get("MxRecoverySlot") not in ("a", "b") or after.get("MxRecoveryPending") != "true" or not (
            after.get("MxRecoveryTime") and re.fullmatch("[0-9a-f]{64}", after.get("MxRecoveryRelease", ""))
        ):
            raise ValueError("Audit preview must write a complete pending recovery record")
        recorded = True
        for key in ("MxRecoverySlot", "MxRecoveryTime", "MxRecoveryPending", "MxRecoveryRelease"):
            before.pop(key, None)
            after.pop(key, None)
        if old != new or before != after:
            raise ValueError("Audit preview changes more than recovery tags")
    if not recorded:
        raise ValueError("Audit preview did not record a recovery intent")


def main(args):
    if len(args) != 1 or args[0] not in ("dev", "production"):
        sys.exit("Usage: apply.py dev|production (no targeting or additional flags)")
    project = Path(__file__).resolve().parent
    env = {k:v for k,v in os.environ.items() if not k.startswith("PULUMI_OPTION_")}
    cmd = ["pulumi", "up", "--stack", args[0]]
    if env.get("MX_RECOVERY_AUDIT") != "1":
        subprocess.run(cmd, env=env, cwd=project, check=True)
        return
    # Freeze the timestamp across preview and apply. Never apply a wider change than the inspected plan.
    env["MX_RECOVERY_TIME"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
    env["PULUMI_EXPERIMENTAL"] = "true"
    with tempfile.TemporaryDirectory() as directory:
        plan = os.path.join(directory, "audit.plan")
        preview = subprocess.check_output(["pulumi","preview","--stack",args[0],"--json","--save-plan",plan], env=env, cwd=project)
        audit_changes(json.loads(preview))
        subprocess.run(cmd + ["--plan", plan], env=env, cwd=project, check=True)


if __name__ == "__main__":
    main(sys.argv[1:])
