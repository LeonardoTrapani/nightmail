// The current gateway stages a body before calling the API. All AWS access for that transport lives here.
import * as aws from "@pulumi/aws";
import * as p from "@pulumi/pulumi";

export function stagingEnv(bucket: string) {
  return { MAILGW_MX_BUCKET: bucket, MAILGW_MX_REGION: "us-east-2" };
}

// Cloud Control's AWS::S3::Bucket read translates both Filter.Tag and Filter.And.Tags to TagFilters.
type BucketRule = { Status: string; Prefix?: string; TagFilters?: { Key: string; Value: string }[];
  ExpirationInDays?: number; ExpirationDate?: string };
export function verifyRetention(bucket: string, rules: BucketRule[] | undefined) {
  if (!Array.isArray(rules)) throw new Error(`Cannot verify six-day staging retention on ${bucket}`);
  for (const rule of rules) {
    // The gateway's conditional PutObject sets checksum and metadata, never object tags.
    if (rule.Status === "Disabled" || rule.TagFilters?.length) continue;
    const prefix = rule.Prefix ?? "";
    if (!("staging/mx-".startsWith(prefix) || prefix.startsWith("staging/mx-"))) continue;
    if (rule.ExpirationDate || (rule.ExpirationInDays !== undefined && rule.ExpirationInDays < 6)) {
      const expiry = rule.ExpirationDate ?? `${rule.ExpirationInDays} days`;
      throw new Error(`${bucket}: MX staging expiry ${expiry}; at least six days required`);
    }
  }
}

export async function productionRetention(buckets: string[]) {
  for (const bucket of new Set(buckets)) {
    const existing = await aws.cloudcontrol.getResource({typeName:"AWS::S3::Bucket", identifier:bucket, region:"us-east-2"});
    verifyRetention(bucket, JSON.parse(existing.properties).LifecycleConfiguration?.Rules);
  }
}

export function staging(vpc: aws.ec2.Vpc, hosts: aws.ec2.SecurityGroup, routes: aws.ec2.RouteTable[]) {
  const endpoint = new aws.ec2.VpcEndpoint("receiving-s3", {
    vpcId: vpc.id, vpcEndpointType: "Gateway", serviceName: "com.amazonaws.us-east-2.s3",
    routeTableIds: routes.map(r => r.id),
  });
  const https = new aws.ec2.SecurityGroupRule("receiving-s3-https", {
    type: "egress", securityGroupId: hosts.id, protocol: "tcp", fromPort: 443, toPort: 443,
    prefixListIds: [endpoint.prefixListId],
  });
  return (zone: string, bucket: string, role: aws.iam.Role) => [https, new aws.iam.RolePolicy("stage-once-"+zone, {
    role: role.name, policy: p.jsonStringify({ Version: "2012-10-17", Statement: [{
      Effect: "Allow", Action: "s3:PutObject", Resource: `arn:aws:s3:::${bucket}/staging/mx-*`,
      Condition: { StringEquals: { "s3:if-none-match": "*", "aws:SourceVpce": endpoint.id } },
    }] }),
  })];
}
