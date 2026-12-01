import * as aws from "@pulumi/aws";
import * as p from "@pulumi/pulumi";

export function sampleTargets(stage: string, subscriber: URL, hosts: aws.ec2.Instance[], tg: aws.lb.TargetGroup) {
  const topic = new aws.sns.Topic("target-health", { name: `nightmail-mx-${stage}-target-health` });
  new aws.sns.TopicSubscription("send-target-health", { topic: topic.arn, protocol: "https",
    endpoint: subscriber.href, rawMessageDelivery: false });
  const role = new aws.iam.Role("read-target-health", { assumeRolePolicy: JSON.stringify({ Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "sts:AssumeRole", Principal: { Service: "lambda.amazonaws.com" } }] }) });
  const name = `nightmail-mx-${stage}-sample-targets`;
  const log = new aws.cloudwatch.LogGroup("sampler-log", { name: "/aws/lambda/"+name, retentionInDays: 14 });
  const access = new aws.iam.RolePolicy("read-and-publish", { role: role.name, policy: p.jsonStringify({
    Version: "2012-10-17", Statement: [
      { Effect: "Allow", Action: "elasticloadbalancing:DescribeTargetHealth", Resource: "*",
        Condition: { StringEquals: { "aws:RequestedRegion": "us-east-2" } } },
      { Effect: "Allow", Action: ["logs:CreateLogStream", "logs:PutLogEvents"], Resource: p.interpolate`${log.arn}:*` },
      { Effect: "Allow", Action: "sns:Publish", Resource: topic.arn },
    ] }) });
  const sampler = new aws.lambda.Function("sample-targets", { name, runtime: "python3.13", architectures: ["arm64"],
    handler: "targets.handler", code: new p.asset.AssetArchive({ "targets.py": new p.asset.FileAsset("./monitor/targets.py") }), role: role.arn, timeout: 20,
    environment: { variables: { GROUP: tg.arn, STAGE: stage, TOPIC: topic.arn,
      SLOTS: p.jsonStringify({ a: hosts[0].id, b: hosts[1].id }) } } }, { dependsOn: [access] });
  const minute = new aws.cloudwatch.EventRule("sample-every-minute", { scheduleExpression: "rate(1 minute)" });
  const permission = new aws.lambda.Permission("sample-by-rule", { action: "lambda:InvokeFunction", function: sampler.name,
    principal: "events.amazonaws.com", sourceArn: minute.arn });
  new aws.cloudwatch.EventTarget("sample-by-rule", { rule: minute.name, arn: sampler.arn }, { dependsOn: [permission] });
  return { sampler, topic };
}

// Each subscription may invoke only for its own source log group. Delivery and retries are independent
// of the minute target sampler; both publish to the same signed SNS subscription.
export function forwardMinutes(stage: string, topic: aws.sns.Topic, groups: aws.cloudwatch.LogGroup[]) {
  const role = new aws.iam.Role("forward-host-minutes", { assumeRolePolicy: JSON.stringify({ Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "sts:AssumeRole", Principal: { Service: "lambda.amazonaws.com" } }] }) });
  const name = `nightmail-mx-${stage}-forward-host-minutes`;
  const log = new aws.cloudwatch.LogGroup("host-minute-log", { name: "/aws/lambda/"+name, retentionInDays: 14 });
  const access = new aws.iam.RolePolicy("publish-host-minutes", { role: role.name, policy: p.jsonStringify({
    Version: "2012-10-17", Statement: [
      { Effect: "Allow", Action: ["logs:CreateLogStream", "logs:PutLogEvents"], Resource: p.interpolate`${log.arn}:*` },
      { Effect: "Allow", Action: "sns:Publish", Resource: topic.arn },
    ] }) });
  const forwarder = new aws.lambda.Function("forward-host-minutes", { name, role: role.arn, runtime: "python3.13",
    architectures: ["arm64"], timeout: 60, handler: "minutes.handler", code: new p.asset.AssetArchive({
      "minutes.py": new p.asset.FileAsset("./monitor/minutes.py"), "record_model.py": new p.asset.FileAsset("./host/record_model.py"),
    }), environment: { variables: { TOPIC: topic.arn,
      GROUPS: p.all(groups.map(g => g.name)).apply(names => JSON.stringify({ [names[0]]: "A", [names[1]]: "B" })) } },
  }, { dependsOn: [access] });
  groups.forEach((group,i) => {
    const permission = new aws.lambda.Permission("forward-host-"+i, { action: "lambda:InvokeFunction",
      function: forwarder.name, principal: "logs.amazonaws.com", sourceArn: p.interpolate`${group.arn}:*` });
    new aws.cloudwatch.LogSubscriptionFilter("forward-host-"+i, { logGroup: group.name, destinationArn: forwarder.arn,
      filterPattern: '{ $.code = "MX_HOST" }' }, { dependsOn: [permission] });
  });
}
