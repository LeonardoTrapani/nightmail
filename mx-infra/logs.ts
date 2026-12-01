// API Gateway signs PutLogEvents, so neither mailgw nor its EC2 profile receives log or metric permissions.
import * as aws from "@pulumi/aws";
import * as p from "@pulumi/pulumi";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export function hostLogs(stage: string, vpc: aws.ec2.Vpc, hosts: aws.ec2.SecurityGroup,
  slots: { zone: string; ip: string; logIp: string; back: aws.ec2.Subnet }[]) {
  const sg = new aws.ec2.SecurityGroup("log-endpoint", { vpcId: vpc.id,
    ingress: [{ protocol: "tcp", fromPort: 443, toPort: 443, securityGroups: [hosts.id] }] });
  const endpoint = new aws.ec2.VpcEndpoint("log-endpoint", { vpcId: vpc.id,
    vpcEndpointType: "Interface", privateDnsEnabled: true, serviceName: "com.amazonaws.us-east-2.execute-api",
    subnetIds: slots.map(s => s.back.id), subnetConfigurations: slots.map(s => ({ subnetId: s.back.id, ipv4: s.logIp })),
    securityGroupIds: [sg.id] });
  const groups = slots.map(s => new aws.cloudwatch.LogGroup("log-"+s.zone, {
    name: `/nightmail/mx/${stage}/${s.zone}`, retentionInDays: 14,
  }));
  const streams = groups.map((g,i) => new aws.cloudwatch.LogStream("events-"+i, { name: "events", logGroupName: g.name }));
  const role = new aws.iam.Role("deliver-logs", { assumeRolePolicy: JSON.stringify({ Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "sts:AssumeRole", Principal: { Service: "apigateway.amazonaws.com" } }] }) });
  const access = new aws.iam.RolePolicy("deliver-logs", { role: role.name, policy: p.jsonStringify({
    Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "logs:PutLogEvents", Resource: streams.map(s => s.arn) }] }) });

  const policy = endpoint.id.apply(vpce => JSON.stringify({ Version: "2012-10-17", Statement: slots.map(s => ({
    Effect: "Allow", Principal: "*", Action: "execute-api:Invoke", Resource: `execute-api:/live/POST/${s.zone}`,
    Condition: { StringEquals: { "aws:SourceVpce": vpce }, IpAddress: { "aws:VpcSourceIp": s.ip+"/32" } },
  })) }));
  const api = new aws.apigateway.RestApi("private-logs", { policy,
    endpointConfiguration:{types:"PRIVATE",vpcEndpointIds:[endpoint.id]} });
  // Create the native model rather than importing Swagger: REST API imports can discard minItems/maxItems.
  const schema = execFileSync("python3",["-IB",fileURLToPath(new URL("./intake.py",import.meta.url))],{encoding:"utf8"});
  const model = new aws.apigateway.Model("projected-batch", {restApi:api.id, name:"ProjectedBatch",contentType:"application/json",schema});
  const validator = new aws.apigateway.RequestValidator("projected-batch",{restApi:api.id,validateRequestBody:true});
  const ready: p.Resource[] = [];
  const definitions = slots.map(s => {
    const path = new aws.apigateway.Resource("log-"+s.zone,{restApi:api.id,parentId:api.rootResourceId,pathPart:s.zone});
    const route = {restApi:api.id,resourceId:path.id,httpMethod:"POST"};
    const method = new aws.apigateway.Method("log-"+s.zone,{...route,authorization:"NONE",requestValidatorId:validator.id,
      requestModels:{"application/json":model.name,"$default":model.name}});
    // 1,048,575 bytes is a multiple of three: the base64 length comparison is exact, including JSON whitespace.
    // An oversize body maps to an invalid PutLogEvents request: no event can be written, and the client gets a 400.
    const template = `#set($events = $input.path('$.logEvents'))
#if($util.base64Encode($input.body).length() > 1398100 || $events.size() > 256)
{}
#else
{"logGroupName":"/nightmail/mx/${stage}/${s.zone}","logStreamName":"events","logEvents":[
#foreach($event in $events)
#set($path = "$.logEvents[$foreach.index].fact")
{"timestamp":$event.timestamp,"message":"$util.escapeJavaScript($input.json($path))"}#if($foreach.hasNext),#end
#end
]}
#end`;
    const integration = new aws.apigateway.Integration("log-"+s.zone,{...route,httpMethod:method.httpMethod,
      type:"AWS",credentials:role.arn,integrationHttpMethod:"POST",uri:"arn:aws:apigateway:us-east-2:logs:action/PutLogEvents",
      passthroughBehavior:"NEVER",requestTemplates:{"application/json":template},requestParameters:{
        "integration.request.header.Content-Type":"'application/x-amz-json-1.1'",
        "integration.request.header.X-Amz-Target":"'Logs_20140328.PutLogEvents'" }});
    for (const [status, pattern] of [["200","2\\d{2}"],["400","4\\d{2}"],["500",undefined]] as const) {
      const name = `log-${s.zone}-${status}`;
      const response = new aws.apigateway.MethodResponse(name,{...route,httpMethod:method.httpMethod,statusCode:status});
      ready.push(new aws.apigateway.IntegrationResponse(name,{...route,statusCode:response.statusCode,selectionPattern:pattern},
        {dependsOn:[integration]}));
    }
    return template;
  });
  const snapshot = new aws.apigateway.Deployment("private-logs",{restApi:api.id,
    triggers:{definition:p.all([schema,policy,role.arn,...definitions]).apply(values => createHash("sha256").update(JSON.stringify(values)).digest("hex"))}},
    {dependsOn:ready});
  const live = new aws.apigateway.Stage("private-logs", { restApi: api.id, deployment: snapshot.id, stageName: "live" },
    { dependsOn: [access] });
  return { groups, apiId: api.id, ready: live };
}
