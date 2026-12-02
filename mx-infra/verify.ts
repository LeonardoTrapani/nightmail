// Execute the real Pulumi program against in-process mocks. No provider plugins or account calls.
import assert from "node:assert/strict";
import { Validator } from "jsonschema";
import { render as velocity } from "velocityjs";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { changedSlot, drill, fingerprint, inspectSnapshot, maintenance, operator, releaseFloor, verifyImage, verifyPeer, verifyDelivery, type MergePins, type Slot, type Snapshot } from "./rollout";
import { lifecycleRules, copiedMailExpiryRules } from "../api/src/mail-controls";
import { verifyRetention } from "./staging";
import * as p from "@pulumi/pulumi";
import type { MockResourceArgs } from "@pulumi/pulumi/runtime/mocks";

const enabled = process.argv.includes("--on");
const stage = process.argv.includes("--production") ? "production" : "dev";
const account = stage === "dev" ? "905840579680" : "009882681002";
// All operator inputs below belong to this mock run, never to the invoking shell.
delete process.env.MX_RECOVERY_SLOT;
delete process.env.MX_RECOVERY_AUDIT;
delete process.env.MX_RECOVERY_TIME;
delete process.env.MX_DELIVERY_COMMAND;
const incident = process.argv.find(s => s.startsWith("--incident="))?.slice("--incident=".length);
let shortRetention = false;
let amiOverride: Record<string,string> = {};
const amiReads: string[] = [];
const reads: string[] = [];
function bucketRules(stagingDays: number) {
  const current = lifecycleRules(true).map(r => ({
    Status:r.Status, Prefix:"Prefix" in r.Filter ? r.Filter.Prefix : undefined,
    TagFilters:"Tag" in r.Filter ? [r.Filter.Tag] : undefined,
    ExpirationInDays:"Expiration" in r ? (r.ID === "bane-staging" ? stagingDays : r.Expiration.Days) : undefined,
  }));
  const copies = copiedMailExpiryRules("nightmail-009882681002-mail-us-east-2").map(r =>
    ({Status:r.Status, TagFilters:[r.Filter.Tag], ExpirationDate:r.Expiration.Date}));
  return [...current,...copies];
}
const resources: MockResourceArgs[] = [];
await p.runtime.setMocks({
  newResource(r) {
    resources.push(r);
    return { id: r.name + "-id", state: { name: r.name, arn: "arn:mock:" + r.name, arnSuffix: r.name,
      publicIp: "192.0.2.1", prefixListId: "pl-s3", ...r.inputs } };
  },
  call(r) {
    if (r.token === "aws:ec2/getAmi:getAmi") {
      const id = r.inputs.filters[0].values[0];
      assert.deepEqual(r.inputs,{region:"us-east-2",filters:[{name:"image-id",values:[id]}]});
      amiReads.push(id);
      return {id,imageOwnerAlias:"amazon",name:"al2023-ami-2023.8.20250908.0-kernel-6.1-arm64",
        architecture:"arm64",state:"available",...(id === slots[1].ami ? amiOverride : {})};
    }
    assert.equal(r.token,"aws:cloudcontrol/getResource:getResource");
    assert.deepEqual(r.inputs,{identifier:r.inputs.identifier,region:"us-east-2",typeName:"AWS::S3::Bucket"});
    reads.push(r.inputs.identifier);
    const days = shortRetention && r.inputs.identifier.endsWith("-b") ? 3 : 6;
    return {properties:JSON.stringify({LifecycleConfiguration:{Rules:bucketRules(days)}})};
  }
}, "nightmail-mx", stage, false, "organization");
const pins = { recording: "a".repeat(40), records: "f".repeat(40) };
const slots: Slot[] = ["a","b"].map((zone,i) => ({revision:String(stage === "production" ? 1 : i+1).repeat(40),
  ...(stage === "production" ? {imageDigest:"sha256:"+"d".repeat(64)} : {}), ami:"ami-"+String(i+1).repeat(17),
  instanceType:stage === "production" ? "m7g.xlarge" : "m7g.large", apiOrigin:`https://${zone}.example.org`,
  bucket:"example-mx-"+zone, tokenParameter:"/example/"+zone}));
const cfg = { enabled: String(enabled), entryName: stage === "dev" ? "inbound.mx-lab.dev.nightmail.dev" : "inbound.mx.nightmail.dev", drillRecipient:"drill@example.org",
  healthSubscriber:slots[0].apiOrigin+"/v1/events/mx", alarmEmail:"operator@example.org", slots:JSON.stringify(slots) };
// Exercise omitted, explicitly empty and populated config in separate full mock stacks.
const testSenders = ["192.0.2.9/32","198.51.100.17/32"];
const sources = incident === "b" ? undefined : incident === "a" ? [] : testSenders;
function configure() {
  p.runtime.setAllConfig(Object.fromEntries(Object.entries(cfg).map(([k,v]) => ["nightmail-mx:"+k,v])));
  if (sources !== undefined) p.runtime.setConfig("nightmail-mx:entrySmtpSourceCidrs",JSON.stringify(sources));
  p.runtime.setConfig("aws:region", "us-east-2");
  p.runtime.setConfig("aws:allowedAccountIds", JSON.stringify([account]));
}
configure();
const empty: Snapshot = {version:3, deployment:{}};
const live: Snapshot = {version:3, deployment:{resources:[
  {type:"aws:lb/targetGroup:TargetGroup", urn:"::smtp", id:"group"},
  ...["a","b"].flatMap(z => ["aws:ec2/instance:Instance","aws:lb/targetGroupAttachment:TargetGroupAttachment"].map(type =>
    ({type, urn:"::mx-"+z, id:"id-"+z, protect:true, outputs:{tags:{MxRelease:"old",MxLogApi:"abcdefghij"}}}))) ]}};
const template = readFileSync(new URL("./host/cloud-init.sh", import.meta.url),"utf8").trimEnd();
const checkedRegistrations:string[]=[];
const io = {
  registrationRelease:(rev:string)=>assert.match(rev,/^[0-9a-f]{40}$/),
  registration:(accountId:string,id:string,doc:string,cmd:string|undefined)=>{
    assert.equal(accountId,account); assert.equal(doc,receiptDoc);
    assert.equal(cmd,"receipt-"+id);
    checkedRegistrations.push(id);
  },
  checkpoint: (name: string) => operator.checkpoint(name, args => {
    assert.deepEqual(args,["stack","export","--stack",stage,"--non-interactive"],"self-managed checkpoint selection");
    return JSON.stringify(empty);
  }),
  releases: (s: Slot[], actual: MergePins) => {
    const qualified = "fe220ca1a8db450ebc75594c0623e6707cdff2dc";
    const floor = stage === "dev" ? qualified : null;
    assert.deepEqual(actual, {recording:floor, records:floor}, "stack selected the wrong release floor");
    releaseFloor(s, pins, () => true);
  },
  image: (ref: string, rev: string) => {
    assert.equal(ref,account+".dkr.ecr.us-east-2.amazonaws.com/nightmail-inbound-mx@"+slots[0].imageDigest);
    assert.equal(rev,slots[0].revision);
  },
  bootstrap: () => template,
  peer: () => { throw new Error("unexpected peer check"); }
};
const protectedNames: string[] = [];
const registrations: string[] = [];
delete process.env.MX_DETACH_SLOT;
process.env.MX_REGISTER_A="receipt-mx-a";
process.env.MX_REGISTER_B="receipt-mx-b";
const closed = enabled && !incident && stage==="production";
if (closed) { delete process.env.MX_REGISTER_A; delete process.env.MX_REGISTER_B; }
const auditTime = "2026-01-02T03:04:05.000Z";
const receiptDoc = drill(stage,cfg.drillRecipient,cfg.entryName).name;
await p.runtime.runInPulumiStack(async () => {
  const {build,outputs} = await import("./stack");
  let delivery: p.Resource | undefined;
  p.runtime.registerStackTransformation(args => {
    if (args.type === "aws:ssm/document:Document") delivery = args.resource;
    if (incident && ["aws:ec2/instance:Instance","aws:lb/targetGroupAttachment:TargetGroupAttachment"].includes(args.type)) {
      assert.ok(delivery && Array.isArray(args.opts.dependsOn) && args.opts.dependsOn.includes(delivery),
        "checkpoint recovery audit before host or attachment changes");
    }
    if (args.type.startsWith("aws:")) registrations.push(args.name);
    if (args.type==="aws:lb/targetGroupAttachment:TargetGroupAttachment") {
      const hooks=args.opts.hooks;
      assert.ok(hooks?.beforeCreate?.length===1 && hooks.beforeUpdate?.[0]===hooks.beforeCreate[0]);
      const hook=hooks.beforeCreate[0]; assert.equal(typeof hook,"function");
      (hook as p.ResourceHookFunction)({newInputs:{targetId:args.name},name:args.name,type:args.type,id:"",urn:""});
      if (args.opts.protect) protectedNames.push(args.type+"::"+args.name);
      // In-process mocks do not implement the engine's callback API; execute the actual bound hook above.
      return {props:args.props,opts:{...args.opts,hooks:undefined}};
    }
    if (args.opts.protect) protectedNames.push(args.type+"::"+args.name);
    return undefined;
  });
  if (incident) {
    const previous = structuredClone(live);
    const saved = inspectSnapshot(previous);
    for (const [i,host] of saved.hosts.entries()) host!.outputs!.tags!.MxRelease = fingerprint({...slots[i],userData:slots[i].revision});
    const fixedIO = {...io, checkpoint:() => previous, bootstrap:(rev: string) => rev};
    const i = incident === "b" ? 1 : 0;
    const intended = incident === "audit" || incident === "a" ? {...slots[i],ami:"ami-"+"3".repeat(17)} : slots[i];
    const release = fingerprint({...intended,userData:intended.revision});
    const record = {MxRecoverySlot:incident === "b" ? "b" : "a",MxRecoveryTime:auditTime,MxRecoveryPending:"true",MxRecoveryRelease:release};
    function addRecord() {
      previous.deployment.resources!.push({urn:"::slot-delivery",type:"aws:ssm/document:Document",outputs:{tags:record}});
    }
    function setIntent() {
      p.runtime.setConfig("nightmail-mx:recoveryRelease",JSON.stringify(intended));
    }
    setIntent();
    if (incident === "audit") {
      process.env.MX_RECOVERY_AUDIT = "1";
      process.env.MX_RECOVERY_TIME = auditTime;
      for (const r of [...saved.hosts,...saved.attachments]) {
        r!.protect = false;
        await assert.rejects(() => build(fixedIO,"a"),/two unchanged, protected/);
        r!.protect = true;
      }
      const host = saved.hosts[0]!.outputs!.tags!;
      host.MxRelease = "old";
      await assert.rejects(() => build(fixedIO,"a"),/two unchanged, protected/);
      host.MxRelease = fingerprint({...slots[i],userData:slots[i].revision});
      addRecord();
      await assert.rejects(() => build(fixedIO,"a"),/pending recovery record already exists/);
      previous.deployment.resources!.pop();
      // The selected slot was already detached. Audit changes only its recovery record,
      // even if the shell retains an earlier registration command.
      previous.deployment.resources=previous.deployment.resources!.filter(r=>r!==saved.attachments[0]);
      return outputs(await build(fixedIO,"a"));
    }
    if (incident === "a" || incident === "b") {
      await assert.rejects(() => build(fixedIO,"a,b"),/Invalid maintenance slot/);
      p.runtime.setConfig("nightmail-mx:maintenanceSlot","b");
      await assert.rejects(() => build(fixedIO,"a"),/one slot/);
      p.runtime.setConfig("nightmail-mx:maintenanceSlot",incident);
      const i = incident === "a" ? 0 : 1, peer = 1-i;
      for (const r of [saved.hosts[peer]!,saved.attachments[peer]!]) {
        r.protect = false;
        await assert.rejects(() => build(fixedIO,incident),/Lock the surviving/);
        r.protect = true;
      }
      const peerTags = saved.hosts[peer]!.outputs!.tags!;
      const original = peerTags.MxRelease;
      saved.hosts[i]!.protect = saved.attachments[i]!.protect = false;
      peerTags.MxRelease = "changing";
      await assert.rejects(() => build(fixedIO,incident),/previously unlocked slot/);
      peerTags.MxRelease = original;
      await assert.rejects(() => build(fixedIO),/unexpected peer check/);
      if (incident === "b") {  // Replacement apply after the unlock has been checkpointed.
        saved.hosts[i]!.outputs!.tags!.MxRelease = "old";
      }
      configure(); // Only the per-apply recovery input is supplied.
      if (incident === "a") saved.hosts[i]!.protect = saved.attachments[i]!.protect = true;
      setIntent();
      await assert.rejects(() => build(fixedIO,incident),/previous pending record/);
      addRecord();
      record.MxRecoveryPending = "false";
      await assert.rejects(() => build(fixedIO,incident),/previous pending record/);
      record.MxRecoveryPending = "true";
      record.MxRecoveryRelease = "0".repeat(64);
      await assert.rejects(() => build(fixedIO,incident),/previous pending record/);
      if (incident === "b") {
        // The intent and saved record agree, but the proposed replacement is different.
        const other = {...intended,instanceType:"m7g.xlarge"};
        p.runtime.setConfig("nightmail-mx:recoveryRelease",JSON.stringify(other));
        record.MxRecoveryRelease = fingerprint({...other,userData:other.revision});
        await assert.rejects(() => build(fixedIO,incident),/previous pending record/);
      }
      assert.deepEqual(registrations,[]);
      setIntent();
      record.MxRecoveryRelease = release;
      process.env.MX_RECOVERY_SLOT = incident;
      if (incident === "a") {
        // An engine-requested replacement presents the program with the unchanged old release.
        // Only the first unlock (both resources still protected in the checkpoint) may propose it.
        for (const [hostProtected, attachmentProtected] of [[false,false],[false,true],[true,false]]) {
          saved.hosts[i]!.protect = hostProtected;
          saved.attachments[i]!.protect = attachmentProtected;
          await assert.rejects(() => build(fixedIO), /Recovery slot a is unlocked/,
            "recovery must reject the unchanged old release after unlock");
        }
        assert.deepEqual(registrations,[]);
        saved.hosts[i]!.protect = saved.attachments[i]!.protect = true;
      }
      return outputs(await build(fixedIO));
    }
    addRecord();
    await assert.rejects(() => build(fixedIO,"b"),/Prove the recovered slot/);
    if (incident === "proven") {
      process.env.MX_DELIVERY_COMMAND = "synthetic";
      return outputs(await build({...fixedIO,peer:(...args: Parameters<typeof operator.peer>) => {
        assert.deepEqual(args,[account,"id-a","group",receiptDoc,Date.parse(auditTime)]);
      }}));
    }
    assert.equal(incident,"relock");
    return outputs(await build(fixedIO));
  }
  if (enabled) {
    for (const invalid of ["not a list", ["0.0.0.0/0"], ["::1/128"], ["bad/32"]]) {
      p.runtime.setConfig("nightmail-mx:entrySmtpSourceCidrs",JSON.stringify(invalid));
      await assert.rejects(() => build(io), /individual IPv4 senders/);
    }
    if (stage === "production") {
      configure();
      for (const [override,error] of [[{imageDigest:undefined},/prebuilt image/],[{imageDigest:"latest"},/Invalid MX image/],
        [{imageDigest:"sha256:"+"a".repeat(64)},/same image digest/],[{instanceType:"m7g.large"},/m7g.xlarge/],
        [{revision:"c".repeat(40)},/same release/]] as const) {
        p.runtime.setConfig("nightmail-mx:slots",JSON.stringify([slots[0],{...slots[1],...override}]));
        await assert.rejects(() => build(io),error);
      }
      configure();
      await assert.rejects(() => build({...io,bootstrap:() => "old host"}),/bootstrap must support/);
      await assert.rejects(() => build({...io,image:() => {throw new Error("unpublished image");}}),/unpublished image/);
      const partial = {...io,checkpoint:() => ({version:3,deployment:{resources:[{type:"aws:ec2/vpc:Vpc",urn:"::mx"}]}})};
      await assert.rejects(() => build({...partial,image:() => {throw new Error("missing image on retry");}}),/missing image on retry/);
      p.runtime.setConfig("nightmail-mx:slots",JSON.stringify([slots[0],{...slots[1],revision:"c".repeat(40)}]));
      await assert.rejects(() => build(partial),/same release/);
      assert.deepEqual(registrations,[]);
    }
    configure();
    p.runtime.setConfig("nightmail-mx:entryName","changed.example.org");
    await assert.rejects(() => build(io),/permanent/);
    p.runtime.setConfig("nightmail-mx:entryName",cfg.entryName);
    for (const [feature,pin] of Object.entries(pins)) {
      assert.throws(() => releaseFloor(slots,{...pins,[feature]:null},() => true), /enable blocked/);
      assert.throws(() => releaseFloor(slots,pins,(base,tip) => !(base === pin && tip === "origin/dev")), /enable blocked/);
    }
    assert.throws(() => releaseFloor(slots,pins,(base,tip) => !(base === slots[1].revision && tip === "origin/dev")), /reviewed dev descendant/);
    // Exercise the real configured floors without requiring git history in the mock checkout.
    const check = () => build({...io, releases:(s, actual) => releaseFloor(s,actual,(_base,tip) => tip === "origin/dev")});
    await assert.rejects(check, stage === "dev" ? /not a reviewed dev descendant/ : /enable blocked/);
    for (const [feature,missing] of Object.entries(pins))
      for (const slot of slots)
        await assert.rejects(() => build({...io, releases: s => releaseFloor(s,pins,
          (base,tip) => base !== missing || tip !== slot.revision)}), new RegExp(feature));
    await assert.rejects(() => build({...io,checkpoint:() => live}), /both MX slots/);
    // A replacement of B inspects A's actual ID, not an address from the shared entry.
    const previous = structuredClone(live);
    const saved = inspectSnapshot(previous);
    saved.hosts[0]!.outputs!.tags!.MxRelease = fingerprint({...slots[0],userData:slots[0].revision+
      (stage === "production" ? account+".dkr.ecr.us-east-2.amazonaws.com/nightmail-inbound-mx@"+slots[0].imageDigest : "")});
    saved.hosts[1]!.protect = saved.attachments[1]!.protect = false;
    p.runtime.setConfig("nightmail-mx:maintenanceSlot","b");
    const peerIO = {...io, checkpoint:() => previous, bootstrap:(rev: string) => rev+(stage === "production" ? "@GATEWAY_IMAGE@" : ""),
      peer:(...args: Parameters<typeof operator.peer>) => {
        assert.deepEqual(args,[account,"id-a","group",drill(stage,cfg.drillRecipient,cfg.entryName).name]);
        throw new Error("peer receipt required");
      }};
    await assert.rejects(() => build(peerIO), /peer receipt required/);
    configure();
  } else {
    await assert.rejects(() => build({...io,checkpoint:() => live}), /disable a provisioned/);
  }
  if (enabled && stage === "dev") {
    for (const [field,value,reason] of [["imageOwnerAlias","other","owner"],["name","amzn2-ami-arm64","Linux 2023"],
      ["architecture","x86_64","arm64"],["state","pending","available"],["id",slots[0].ami,"another AMI"]]) {
      amiOverride = {[field]:value};
      await assert.rejects(() => build(io),new RegExp(slots[1].ami+".*"+reason));
      assert.deepEqual(registrations,[],"AMI refusal must precede registration");
    }
    amiOverride = {};
  }
  amiReads.length = 0;
  if (enabled && stage === "production") {
    shortRetention = true;
    await assert.rejects(() => build(io),/example-mx-b: MX staging expiry 3 days; at least six days/);
    assert.deepEqual(registrations,[],"no AWS resources may register before all bucket reads pass");
    assert.deepEqual(reads,["example-mx-a","example-mx-b"]);
    reads.length = 0;
    shortRetention = false;
    amiReads.length = 0;
  }
  return outputs(await build(io));
});
await p.runtime.disconnect();
const all = (type: string) => resources.filter(r => r.type === type).map(r => r.inputs);
if (enabled) {
  const ingress = all("aws:ec2/securityGroupRule:SecurityGroupRule").filter(r => r.securityGroupId === "entry-id" && r.type === "ingress");
  const expected = sources?.length ? [{securityGroupId:"entry-id",type:"ingress",protocol:"tcp",fromPort:25,toPort:25,cidrBlocks:sources}] : [];
  assert.deepEqual(ingress, expected, "entry admits exactly the configured SMTP senders");
}
if (incident) {
  for (const z of ["a","b"])
    for (const type of ["aws:ec2/instance:Instance","aws:lb/targetGroupAttachment:TargetGroupAttachment"])
      assert.equal(protectedNames.includes(type+"::mx-"+z),z !== incident && !(incident==="audit" && z==="a" && type.includes("targetGroupAttachment")), type+" protection for "+z);
  const [document] = all("aws:ssm/document:Document");
  const tags = document.tags;
  if (incident === "a" || incident === "b") {
    assert.equal(tags.MxRecoverySlot,incident);
    assert.ok(Math.abs(Date.now()-Date.parse(tags.MxRecoveryTime)) < 60000,"recovery must record its UTC time");
    assert.equal(tags.MxRecoveryPending,"true");
  } else assert.deepEqual(tags,{MxRecoverySlot:"a",MxRecoveryTime:auditTime,MxRecoveryPending:String(incident !== "proven"),
    MxRecoveryRelease:fingerprint({...slots[0],ami:incident === "audit" ? "ami-"+"3".repeat(17) : slots[0].ami,userData:slots[0].revision})});
  if (incident === "audit") {
    assert.ok(amiReads.includes("ami-"+"3".repeat(17)));
    assert.deepEqual(checkedRegistrations,["mx-b"],"audit preserves the absent target");
  }
} else if (!enabled) {
  assert.deepEqual(amiReads,[]);
  assert.equal(resources.filter(r => r.type.startsWith("aws:")).length, 0);
} else {
  assert.deepEqual(amiReads,slots.map(s => s.ami));
  const [lb] = all("aws:lb/loadBalancer:LoadBalancer"), [tg] = all("aws:lb/targetGroup:TargetGroup");
  assert.equal(lb.subnetMappings.length, 2);
  assert.equal(new Set(lb.subnetMappings.map((s: any) => s.allocationId)).size, 2);
  assert.equal(lb.enableCrossZoneLoadBalancing, true);
  assert.deepEqual([tg.targetType, tg.port, tg.protocol, tg.preserveClientIp, tg.proxyProtocolV2], ["instance",25,"TCP","true",false]);
  assert.deepEqual([tg.healthCheck.protocol,tg.healthCheck.path,tg.healthCheck.port,tg.healthCheck.matcher], ["HTTP","/health","8080","200"]);
  assert.deepEqual([tg.healthCheck.interval, tg.healthCheck.timeout, tg.healthCheck.healthyThreshold, tg.healthCheck.unhealthyThreshold],
    [10, 5, 2, 2]);
  assert.equal(tg.targetHealthStates[0].enableUnhealthyConnectionTermination, false);
  assert.ok(tg.targetHealthStates[0].unhealthyDrainingInterval >= 100);
  assert.equal(tg.connectionTermination, false);
  assert.ok(Number(tg.deregistrationDelay) >= 100);
  const [listener] = all("aws:lb/listener:Listener");
  assert.deepEqual([listener.port, listener.protocol, listener.tcpIdleTimeoutSeconds], [25, "TCP", 350]);
  const hosts = all("aws:ec2/instance:Instance");
  assert.equal(hosts.length, 2);
  for (const h of hosts) {
    assert.equal(h.associatePublicIpAddress, false);
    assert.equal(h.metadataOptions.httpTokens, "required");
    assert.equal(h.metadataOptions.httpPutResponseHopLimit, 1);
    assert.equal(h.metadataOptions.httpProtocolIpv6, "disabled");
  }
  const ids = all("aws:lb/targetGroupAttachment:TargetGroupAttachment").map(a => a.targetId);
  assert.equal(new Set(ids).size, closed ? 0 : 2);
  assert.deepEqual(checkedRegistrations.sort(),closed ? [] : ["mx-a","mx-b"]);
  for (const [i,z] of ["a","b"].entries()) {
    const host = hosts.find(h => h.tags.Name.endsWith("-"+z));
    assert.equal(host.ami, slots[i].ami);
    assert.equal(host.instanceType, slots[i].instanceType);
    assert.ok(host.userData.includes(slots[i].revision) && host.userData.includes(slots[i].tokenParameter!));
    const env = Buffer.from(host.userData.match(/printf %s (\S+) \| base64/)[1], "base64").toString();
    assert.ok(!env.includes("MAILGW_MX_API_TOKEN="));
    for (const value of [slots[i].apiOrigin, slots[i].bucket, "MAILGW_MX_SLOT="+z.toUpperCase()]) assert.ok(env.includes(value));
    assert.ok(host.userData.includes("private-logs-id.execute-api.us-east-2.amazonaws.com/live/"+z));
    assert.equal(host.tags.MxRelease, fingerprint({ami:host.ami, instanceType:host.instanceType, userData:host.userData}));
    for (const type of ["aws:ec2/instance:Instance","aws:lb/targetGroupAttachment:TargetGroupAttachment"])
      assert.equal(protectedNames.includes(type+"::mx-"+z),!closed || type==="aws:ec2/instance:Instance");
    const statements = all("aws:iam/rolePolicy:RolePolicy").filter(r => r.role === "gateway-"+z)
      .flatMap(r => JSON.parse(r.policy).Statement);
    const pull = statements.filter(s => String(s.Action).includes("ecr:"));
    assert.deepEqual(statements.filter(s => !pull.includes(s)).map(s => s.Action).sort(), ["s3:PutObject","ssm:GetParameter"]);
    if (stage === "production") {
      assert.ok(host.userData.includes("nightmail-inbound-mx@"+slots[i].imageDigest));
      assert.deepEqual(pull.map(s => s.Resource), ["*", "arn:aws:ecr:us-east-2:"+account+":repository/nightmail-inbound-mx"]);
    } else assert.deepEqual(pull,[]);
    const put = statements.find(s => s.Action === "s3:PutObject");
    assert.equal(put.Resource, `arn:aws:s3:::example-mx-${z}/staging/mx-*`);
    assert.equal(put.Condition.StringEquals["s3:if-none-match"], "*");
    assert.ok(put.Condition.StringEquals["aws:SourceVpce"]);
    assert.equal(statements.find(s => s.Action === "ssm:GetParameter").Resource, `arn:aws:ssm:us-east-2:${account}:parameter/example/${z}`);
  }
  assert.deepEqual(reads,stage === "production" ? ["example-mx-a","example-mx-b"] : []);
  assert.equal(all("aws:ec2/vpcEndpoint:VpcEndpoint").filter(e => e.vpcEndpointType === "Gateway").length, 1);
  assert.deepEqual(new Set(all("aws:ec2/subnet:Subnet").map(s => s.availabilityZone)), new Set(["us-east-2a","us-east-2b"]));
  const [logs] = all("aws:apigateway/restApi:RestApi");
  assert.equal(logs.endpointConfiguration.types, "PRIVATE");
  assert.ok(logs.endpointConfiguration.vpcEndpointIds.includes("log-endpoint-id"));
  const logPolicy = JSON.parse(logs.policy).Statement;
  const [model] = all("aws:apigateway/model:Model");
  const [validator] = all("aws:apigateway/requestValidator:RequestValidator");
  assert.equal(validator.validateRequestBody,true);
  const methods = all("aws:apigateway/method:Method");
  assert.equal(methods.length,2);
  for (const m of methods) {
    assert.equal(m.requestValidatorId,"projected-batch-id");
    assert.deepEqual(m.requestModels,{"application/json":model.name,"$default":model.name});
  }
  const schema = JSON.parse(model.schema), checker = new Validator();
  const sample = {timestamp:123,fact:{message:"MX_HOST",code:"MX_HOST",minutes:[{closed:true,replies:{"rcpt/550:unclaimed:written":2}}]}};
  const os = {timestamp:124,fact:{message:"MX_HOST_OS",code:"MX_HOST_OS",fd_free:32760,clock_error_ms:null,ack_clock_known:false,
    at:124,clock_warning:1,memoryPct:35,diskPct:12,dnssec_good:1,dnssec_bogus:1,conntrack_free:5000,signature_age_s:60}};
  const valid = (logEvents: unknown[]) => checker.validate({logEvents},schema).valid;
  const withLoss = (projection_loss: Record<string,number>) => ({...os,fact:{...os.fact,projection_loss,projection_loss_total:3}});
  assert.ok(valid([sample,os,withLoss({MX_MESSAGE:2,other:1})]),"intake must accept old and new OS ticks");
  assert.ok(!valid([withLoss({unregistered:1})]) && !valid([withLoss({MX_SESSION:-1})]),"loss vocabulary and counts must be bounded");
  for (const bad of [[],Array(257).fill(sample),[{message:"raw",timestamp:1}],[{...sample,timestamp:"123"}],[{timestamp:1,fact:{code:"MX_HOST_OS",message:"MX_HOST_OS"}}],
    [{...sample,fact:{...sample.fact,raw:"private"}}],[{...os,fact:{...os.fact,message:"MX_HOST"}}],
    [{...sample,fact:{...sample.fact,minutes:[{replies:{"raw address":3}}]}}]]) assert.equal(valid(bad),false);
  const integrations = all("aws:apigateway/integration:Integration");
  assert.equal(integrations.length,2);
  for (const int of integrations) {
    assert.equal(int.passthroughBehavior,"NEVER");
    const template = int.requestTemplates["application/json"];
    function mapped(events: (typeof sample | typeof os)[], bytes?: number) {
      const body = JSON.stringify({logEvents:events}).padEnd(bytes ?? 0," ");
      return JSON.parse(velocity(template,{
        input:{body,path:() => events,json:(path: string) => {
          const index = path.match(/^\$\.logEvents\[(\d+)\]\.fact$/);
          assert.ok(index,path); return JSON.stringify(events[Number(index[1])].fact);
        }},
        util:{base64Encode:(s: string) => Buffer.from(s).toString("base64"),
          escapeJavaScript:(s: string) => JSON.stringify(s).slice(1,-1)}
      },{},{escape:false,customMethodHandlers:[{uid:"length",
        match:({property}) => property === "length" || property === "size",resolve:({context}) => context.length}]}));
    }
    const mappedBatch = mapped([sample,os]);
    assert.deepEqual(mappedBatch.logEvents,[sample,os].map(e => ({timestamp:e.timestamp,message:JSON.stringify(e.fact)})));
    assert.equal(mapped([sample],1048575).logEvents.length,1);
    assert.deepEqual(mapped([sample],1048576),{});
    assert.deepEqual(mapped(Array(257).fill(sample)),{});
  }
  assert.deepEqual(logPolicy.map((s: any) => s.Condition.IpAddress["aws:VpcSourceIp"]).sort(),
    hosts.map(h => h.privateIp+"/32").sort());
  const [intake] = all("aws:ec2/vpcEndpoint:VpcEndpoint").filter(e => e.vpcEndpointType === "Interface");
  assert.deepEqual(intake.subnetConfigurations.map((s: any) => s.ipv4).sort(),["10.84.0.107","10.84.0.43"]);
  assert.ok(intake.subnetConfigurations.every((s: any) => !hosts.some(h => h.privateIp === s.ipv4)));
  const rules = all("aws:ec2/securityGroupRule:SecurityGroupRule");
  assert.deepEqual(rules.filter(r => r.securityGroupId === "hosts-id" && r.type === "ingress").map(r => r.fromPort).sort(),
    [25, 8080]);
  assert.equal(rules.find(r => r.type === "ingress" && r.fromPort === 8080)?.sourceSecurityGroupId, "entry-id");
  assert.equal(rules.find(r => r.securityGroupId === "hosts-id" && r.type === "ingress" && r.fromPort === 25)?.sourceSecurityGroupId, "entry-id");
  const receivers = all("aws:sns/topicSubscription:TopicSubscription").filter(s => s.protocol === "https");
  assert.deepEqual(receivers.map(s => [s.endpoint,s.topic,s.rawMessageDelivery]), [[cfg.healthSubscriber,"arn:mock:target-health",false]]);
  const subscriptions = all("aws:cloudwatch/logSubscriptionFilter:LogSubscriptionFilter");
  assert.deepEqual(subscriptions.map(s => s.logGroup).sort(), [`/nightmail/mx/${stage}/a`, `/nightmail/mx/${stage}/b`]);
  assert.ok(subscriptions.every(s => s.filterPattern === '{ $.code = "MX_HOST" }' && s.destinationArn === 'arn:mock:forward-host-minutes'));
  const sampler = all("aws:lambda/function:Function").find(fn => fn.handler === "targets.handler");
  const group = all("aws:cloudwatch/logGroup:LogGroup").find(g => g.name === "/aws/lambda/"+sampler.name);
  assert.equal(group?.retentionInDays, 14);
  const policy = all("aws:iam/rolePolicy:RolePolicy").flatMap(r => JSON.parse(r.policy).Statement);
  assert.ok(policy.some(s => s.Action.includes("logs:CreateLogStream") && s.Action.includes("logs:PutLogEvents") && s.Resource === "arn:mock:sampler-log:*"));
  const alarms = all("aws:cloudwatch/metricAlarm:MetricAlarm");
  assert.ok(!alarms.some(a => a.metricName === "TCP_Client_Reset_Count"));
  for (const n of [1,2]) {
    const a = alarms.find(a => a.name.endsWith("healthy-below-"+n));
    assert.deepEqual([a.threshold, a.period, a.evaluationPeriods, a.treatMissingData], [n, 60, n, "breaching"]);
  }
  const filters = all("aws:cloudwatch/logMetricFilter:LogMetricFilter");
  // For any sampled record, allow every non-type condition to be true. Even then no filter may match.
  // Only evaluate the positive JSON-pattern grammar used here; an unknown operator needs an explicit test.
  const sources = new Set(["MX_HOST","MX_HOST_OS","MX_DEPENDENCY","MX_MESSAGE","MX_SCAN_FAILED","MX_SPAM_NOT_SCANNED","MX_SPAM_SCAN_UNFINISHED"]);
  for (const f of filters) {
    const expr: string = f.pattern.slice(1,-1).replace(/\$\.(\w+)\s+(=|>=|IS)\s+("[^"]*"|TRUE|FALSE|\*|-?\d+)/g,
      (_: string,key: string,operator: string,value: string) => {
        const knownSource = operator === "=" && (key === "code" || key === "message") && sources.has(value.slice(1,-1));
        return knownSource ? "0" : "1";
      });
    assert.match(expr,/^[\s01&|()]+$/);
    // After replacing predicates with 0/1, & and | have the same precedence as AND and OR.
    const evaluate = (text: string): number => Number(text.split("|").some(group => group.split("&").every(n => n === "1")));
    let text = expr.replace(/\s+/g,"").replaceAll("&&","&").replaceAll("||","|");
    while (/\([^()]*\)/.test(text)) text = text.replace(/\(([^()]*)\)/g, (_,part) => String(evaluate(part)));
    assert.equal(evaluate(text),0,"sampled session could match "+f.metricTransformation.name+": "+f.pattern);
  }
  const patterns = (metric: string) => filters.filter(f => f.metricTransformation.name === metric).map(f => f.pattern);
  for (const z of ["a","b"]) {
    const a = alarms.find(a => a.metricName === "Heartbeat-"+z);
    assert.deepEqual([a.period,a.evaluationPeriods,a.threshold,a.treatMissingData,a.comparisonOperator],[60,2,1,"breaching","LessThanThreshold"]);
    assert.deepEqual(patterns("Heartbeat-"+z), ['{ $.code = "MX_HOST" }']);
    assert.equal(filters.find(f => f.metricTransformation.name === "Heartbeat-"+z)?.metricTransformation.defaultValue,"0");
    assert.equal(alarms.find(a => a.metricName === "ClockWarning-"+z)?.threshold,1);
    for (const [name,field] of Object.entries({FdFree:"fd_free",ConntrackFree:"conntrack_free",ClockErrorMs:"clock_error_ms",
      ClockWarning:"clock_warning",DnssecGood:"dnssec_good",DnssecBogus:"dnssec_bogus",SignatureAge:"signature_age_s"})) {
      const [g] = filters.filter(f => f.metricTransformation.name === name+"-"+z);
      assert.equal(g.metricTransformation.value,"$."+field);
    }
  }
  const loss = alarms.find(a => a.metricName === "ProjectionLoss");
  assert.deepEqual([loss?.statistic,loss?.threshold,loss?.period,loss?.evaluationPeriods],["Sum",1,60,1],"projection loss must page on increase");
  assert.deepEqual(patterns("ProjectionLoss"),Array(2).fill('{ $.code = "MX_HOST_OS" && $.projection_loss_total >= 1 }'));
  assert.ok(filters.filter(f => f.metricTransformation.name === "ProjectionLoss").every(f => f.metricTransformation.value === "$.projection_loss_total"));
  const illegal = alarms.find(a => a.metricName === "Illegal5xx");
  assert.deepEqual([illegal.statistic, illegal.threshold], ["Maximum",1]);
  assert.deepEqual(patterns("Illegal5xx"),Array(2).fill('{ $.code = "MX_HOST" && $.illegal_5xx >= 1 }'));
  assert.ok(filters.filter(f => f.metricTransformation.name === "Illegal5xx").every(f => f.metricTransformation.value === "$.illegal_5xx"));
  assert.equal(alarms.find(a => a.metricName === "UnplannedRestart")?.threshold,1);
  assert.deepEqual(patterns("UnplannedRestart"),Array(2).fill('{ $.code = "MX_HOST" && $.unplanned_restart IS TRUE }'));
  assert.ok(patterns("SpamNotScanned").every(p => ["MX_SPAM_SCAN_UNFINISHED","mailScan","spamNotScanned"].every(k => p.includes(k))));
  assert.ok(patterns("CommitFailed").every(p => p.includes("commitFailed")));
  const production = stage === "production";
  assert.equal(new Set(filters.map(f => f.metricTransformation.name)).size,production ? 30 : 28);
  assert.equal(alarms.length,production ? 26 : 22);
  for (const a of alarms) {
    const actions = production && !a.name.endsWith("-below-30") ? ["arn:mock:alerts","arn:aws:sns:us-east-2:009882681002:bane-alerts"] : ["arn:mock:alerts"];
    assert.deepEqual(a.alarmActions,actions);
    assert.deepEqual(a.okActions,actions);
  }
  if (production) for (const z of ["a","b"]) {
    const metric = "CertDays-"+z;
    assert.deepEqual(patterns(metric),['{ $.code = "MX_HOST" && $.cert_days >= -2147483648 }']);
    for (const days of [30,7]) {
      const a = alarms.find(a => a.name.endsWith("certificate-"+z+"-below-"+days));
      assert.deepEqual([a.metricName,a.statistic,a.threshold,a.period,a.evaluationPeriods,a.comparisonOperator,a.treatMissingData],
        [metric,"Minimum",days,300,2,"LessThanThreshold","breaching"]);
    }
  }
  const skipped = alarms.find(a => a.name.endsWith("SpamNotScanned"));
  assert.equal(skipped.threshold, 2);
  assert.ok(skipped.metricQueries.some((q:any) => q.expression?.includes("errors >= 3")));
  assert.equal(all("aws:route53/record:Record").length, 0);
}
const manifest = {schemaVersion:2,config:{digest:"sha256:fixture"},layers:[]};
const config = {os:"linux",architecture:"arm64",config:{Labels:{"org.opencontainers.image.revision":"fixture"}}};
const inspect = (raw: object, cfg: object) => (mode: string) => mode === "--raw" ? raw : cfg;
verifyImage("example","fixture",inspect(manifest,config));
assert.throws(() => verifyImage("example","fixture",inspect({manifests:[]},config)),/single-platform/);
assert.throws(() => verifyImage("example","wrong",inspect(manifest,config)),/revision/);
assert.throws(() => verifyImage("example","fixture",inspect(manifest,{...config,architecture:"amd64"})),/arm64/);
assert.equal(inspectSnapshot({version:3,deployment:{}}).exists,false);
for (const deployment of [null, [], "bad", {resources:null}, {resources:{}}, {resources:[{}]},
  {pending_operations:{}},{pending_operations:[{}]},{resources:[{type:"aws:example",urn:5}]}]) {
  assert.throws(() => inspectSnapshot({version:3,deployment} as Snapshot),/checkpoint/);
}
const interrupted=inspectSnapshot(empty);
interrupted.hosts[0]={type:"aws:ec2/instance:Instance",urn:"::mx-a",id:"a",protect:true,outputs:{tags:{MxRelease:"same"}}};
assert.equal(changedSlot(interrupted,["same","next"]),undefined);
assert.throws(()=>changedSlot(interrupted,["different","next"]),/both MX slots/);
const state = inspectSnapshot(live);
assert.throws(() => inspectSnapshot({...live,deployment:{...live.deployment,pending_operations:[{}]}}));
assert.throws(() => maintenance(state, undefined, 1), /Arm/);
assert.equal(maintenance(state,"a",undefined),0);
assert.throws(() => maintenance(state,"a",0), /unlocked/);
state.hosts[0]!.protect = state.attachments[0]!.protect = false;
assert.equal(maintenance(state,"a",0),0);
assert.throws(() => maintenance(state,"a",1), /unlocked/);
assert.throws(() => maintenance(state,"b",undefined), /Lock/);
const now = Date.now();
const doc = drill(stage,"drill@example.org","mx.example.org").name;
const receipt = {ResponseCode:0, Status:"Success", InstanceId:"id-a", DocumentName:doc,
  ExecutionEndDateTime:new Date(now-15*60000).toISOString(), StandardOutputContent:"slot delivery accepted\n"};
const target = {Target:{Id:"id-a"},TargetHealth:{State:"healthy"}};
verifyPeer("id-a",doc,target,receipt,now);
for (const age of [0,90000,90001]) {
  const check=()=>verifyDelivery("id-a",doc,{...receipt,ExecutionEndDateTime:new Date(now-age).toISOString()},now,0,90000);
  if (age<=90000) check(); else assert.throws(check,/direct delivery/);
}
assert.throws(() => verifyPeer("id-a",doc,target,receipt,now,now-1000), /direct delivery/);
for (const change of [{InstanceId:"id-b"},{DocumentName:"another"},{Status:"Failed"},{ResponseCode:1},
  {StandardOutputContent:""},{ExecutionEndDateTime:new Date(now+1).toISOString()},{ExecutionEndDateTime:new Date(now-15*60000-1).toISOString()}])
  assert.throws(() => verifyPeer("id-a",doc,target,{...receipt,...change},now));
for (const bad of [{...target,Target:{Id:"id-b"}},{...target,TargetHealth:{State:"draining"}}])
  assert.throws(() => verifyPeer("id-a",doc,bad,receipt,now));
const early = {Status:"Enabled",ExpirationInDays:5};
for (const rule of [early,{...early,Prefix:"staging/mx-part"},{Status:"Enabled",ExpirationDate:"2027-01-01"},
  {...early,ObjectSizeGreaterThan:100}, {...early,Prefix:"staging/mx-",TagFilters:[]}])
  assert.throws(() => verifyRetention("fixture",[rule]), /six days/);
verifyRetention("fixture",[{...early,Status:"Disabled"},{...early,Prefix:"elsewhere/"},{...early,ExpirationInDays:6},
  {...early,Prefix:"staging/",TagFilters:[{Key:"bane-kind",Value:"orphan"},{Key:"other",Value:"value"}]}]);
verifyRetention("fixture",bucketRules(6));
assert.throws(() => verifyRetention("fixture",bucketRules(3)),/fixture: MX staging expiry 3 days/);
assert.throws(() => verifyRetention("fixture",undefined));
if (enabled && stage === "dev" && !incident) {
  for (const mode of ["audit","a","b","relock","proven"]) {
    const test = spawnSync(process.execPath,[import.meta.filename,"--on","--incident="+mode],{encoding:"utf8"});
    assert.equal(test.status,0,test.stdout+test.stderr);
    if (mode === "a" || mode === "b") assert.match(test.stderr+test.stdout,new RegExp("MX recovery: slot "+mode+" unlocked"));
  }
}
console.log(enabled ? "Two-zone resource contract passed" : "Disabled stack registers no AWS resources");
