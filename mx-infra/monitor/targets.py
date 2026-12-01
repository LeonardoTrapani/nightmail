"""Called every minute. Publish AWS's view without host addresses, instance IDs or free-form descriptions."""
import datetime
import json
import os
import boto3

def handler(event, context):
    lb = boto3.client("elbv2")
    slots = json.loads(os.environ["SLOTS"])
    sampled_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    result = lb.describe_target_health(TargetGroupArn=os.environ["GROUP"],
        Targets=[{"Id": instance, "Port": 25} for instance in slots.values()])
    states = {row["Target"]["Id"]: row["TargetHealth"] for row in result["TargetHealthDescriptions"]}
    payload = {"v": 1, "code": "MX_TARGET_HEALTH", "stage": os.environ["STAGE"],
               "sampledAt": sampled_at,
               "slots": [{"slot": slot.upper(), "state": states.get(i, {}).get("State", "unknown"),
                          "reason": states.get(i, {}).get("Reason")} for slot, i in slots.items()]}
    boto3.client("sns").publish(TopicArn=os.environ["TOPIC"], Message=json.dumps(payload))
