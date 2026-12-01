import * as aws from "@pulumi/aws";
import * as p from "@pulumi/pulumi";

export function monitor(stage: string, email: string, hosts: aws.ec2.Instance[], groups: aws.cloudwatch.LogGroup[],
  lb: aws.lb.LoadBalancer, tg: aws.lb.TargetGroup, sampler: aws.lambda.Function) {
  const topic = new aws.sns.Topic("alerts");
  new aws.sns.TopicSubscription("operator", { topic: topic.arn, protocol: "email", endpoint: email });
  // The existing confirmed Ohio pager is independent of both Nightmail and the new email subscription.
  const actions = stage === "production" ? [topic.arn,"arn:aws:sns:us-east-2:009882681002:bane-alerts"] : [topic.arn];
  const ns = "Nightmail/MX/"+stage;
  function alarm(name: string, description: string, namespace: string, metricName: string, statistic: string, threshold: number,
    period: number, evaluationPeriods: number, dimensions: Record<string,p.Input<string>> = {}, low = false, missing = "notBreaching", destinations = actions) {
    new aws.cloudwatch.MetricAlarm(name, { name: `nightmail-mx-${stage}-${name}`, alarmDescription: description, namespace,
      metricName, statistic, period, evaluationPeriods, threshold, dimensions, alarmActions: destinations, okActions: destinations,
      comparisonOperator: low ? "LessThanThreshold" : "GreaterThanOrEqualToThreshold", treatMissingData: missing });
  }
  alarm("target-sampler", "Check the target sampler, its role and SNS delivery.", "AWS/Lambda", "Errors", "Sum", 1, 60, 1,
    { FunctionName: sampler.name });
  for (const threshold of [2,1]) {
    alarm("healthy-below-"+threshold, "Inspect target health and gateway dependencies before touching the other host.",
      "AWS/NetworkELB", "HealthyHostCount", "Minimum", threshold, 60, threshold === 1 ? 1 : 2,
      { LoadBalancer: lb.arnSuffix, TargetGroup: tg.arnSuffix }, true, "breaching");
  }
  for (const side of ["ELB","Target"]) {
    alarm("resets-"+side.toLowerCase(), "Compare reset sources, deploy time and healthy targets.",
      "AWS/NetworkELB", "TCP_"+side+"_Reset_Count", "Sum", 10, 60, 2, { LoadBalancer: lb.arnSuffix });
  }
  const events = {
    DependencyDown: '{ $.message = "MX_DEPENDENCY" && $.working IS FALSE }',
    SpamNotScanned: '{ (($.message = "MX_SPAM_NOT_SCANNED" || $.message = "MX_SPAM_SCAN_UNFINISHED") && $.mailScan IS TRUE) || ($.message = "MX_MESSAGE" && $.spamNotScanned IS TRUE) }',
    ScanFailed: '{ $.message = "MX_SCAN_FAILED" }',
    CommitFailed: '{ $.message = "MX_MESSAGE" && ($.commitFailed IS TRUE || $.outcome = "commit failed" || $.outcome = "not_recorded" || $.outcome = "commit too large") }',
  };
  hosts.forEach((host,i) => {
    const z = i ? "b" : "a";
    alarm("cpu-"+z, "Inspect scanner load and post-DATA latency.", "AWS/EC2", "CPUUtilization", "Average",
      85, 300, 3, { InstanceId: host.id });
    function filter(name: string, pattern: string, metric: string, value: string, defaultValue?: string) {
      new aws.cloudwatch.LogMetricFilter(name+"-"+z, { logGroupName: groups[i].name, pattern,
        metricTransformation: { namespace: ns, name: metric, value, defaultValue } });
    }
    for (const [name,field] of [["Memory","memoryPct"],["Disk","diskPct"]]) {
      const metric = name+"Pct-"+z;
      filter(name, `{ $.message = "MX_HOST_OS" && $.${field} = * }`, metric, "$."+field);
      alarm(name.toLowerCase()+"-"+z, "Check the host, local spool and log shipping.", ns, metric, "Maximum",
        85, 60, 3, {}, false, "breaching");
    }
    for (const [name, field] of [["FdFree","fd_free"],["ConntrackFree","conntrack_free"],["ClockErrorMs","clock_error_ms"],
      ["ClockWarning","clock_warning"],["DnssecGood","dnssec_good"],["DnssecBogus","dnssec_bogus"],["SignatureAge","signature_age_s"]]) {
      filter(name, `{ $.code = "MX_HOST_OS" && $.${field} >= 0 }`, name+"-"+z, "$."+field);
    }
    alarm("clock-"+z, "Check chronyc tracking against Amazon Time Sync; check ACK uncertainty.", ns, "ClockWarning-"+z,
      "Maximum", 1, 60, 1);
    if (stage === "production") {
      const metric = "CertDays-"+z;
      filter("Certificate", '{ $.code = "MX_HOST" && $.cert_days >= -2147483648 }', metric, "$.cert_days");
      for (const days of [30,7]) {
        alarm("certificate-"+z+"-below-"+days, "Renew STARTTLS for the entry and verify the chain on both slots.", ns,
          metric, "Minimum", days, 300, 2, {}, true, "breaching", days === 30 ? [topic.arn] : actions);
      }
    }
    filter("Heartbeat", '{ $.code = "MX_HOST" }', "Heartbeat-"+z, "1", "0");
    alarm("heartbeat-"+z, "Gateway heartbeat missing; compare the slot's journal with its NLB health.", ns, "Heartbeat-"+z,
      "Sum", 1, 60, 2, {}, true, "breaching");
    filter("ProjectionLoss", '{ $.code = "MX_HOST_OS" && $.projection_loss_total >= 1 }', "ProjectionLoss", "$.projection_loss_total");
    filter("Illegal5xx", '{ $.code = "MX_HOST" && $.illegal_5xx >= 1 }', "Illegal5xx", "$.illegal_5xx");
    filter("Restart", '{ $.code = "MX_HOST" && $.unplanned_restart IS TRUE }', "UnplannedRestart", "1");
    filter("ScanAttempts", '{ $.message = "MX_MESSAGE" && $.scanAttempted IS TRUE }', "ScanAttempts", "1");
    for (const [name,pattern] of Object.entries(events)) filter(name, pattern, name, "1");
  });
  alarm("ProjectionLoss", "Inspect the slot’s OS tick for rejected record types; compare shipper and intake versions.", ns, "ProjectionLoss", "Sum", 1, 60, 1);
  alarm("Illegal5xx", "Inspect the slot’s minute reply counters and drain an offender.", ns, "Illegal5xx", "Maximum", 1, 60, 1);
  for (const name of ["DependencyDown", "CommitFailed", "UnplannedRestart"])
    alarm(name, "Inspect the final outcome and dependency transitions for the affected host.", ns, name, "Sum", 1, 60, 1);
  for (const name of ["ScanFailed", "SpamNotScanned"]) {
    const series = (id: string, metricName: string) => ({ id, returnData: false,
      metric: { namespace: ns, metricName, period: 900, stat: "Sum" } });
    new aws.cloudwatch.MetricAlarm(name, { name: `nightmail-mx-${stage}-${name}`,
      alarmDescription: "Compare scanner health, message size and latency; drain a failing scanner host.",
      evaluationPeriods: 1, comparisonOperator: "GreaterThanThreshold", threshold: 2,
      metricQueries: [series("attempts", "ScanAttempts"), series("errors", name),
        { id: "rate", expression: "IF((attempts > 0) AND (errors >= 3), 100 * errors / attempts, 0)", returnData: true }],
      treatMissingData: "notBreaching", alarmActions: actions, okActions: actions });
  }
}
