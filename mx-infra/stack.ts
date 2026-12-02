import { isIPv4 } from "node:net";
import * as aws from "@pulumi/aws";
import * as p from "@pulumi/pulumi";
import { staging, stagingEnv, productionRetention } from "./staging";
import { monitor } from "./alarms";
import { forwardMinutes, sampleTargets } from "./targets";
import { hostLogs } from "./logs";
import { changedSlot, drill, fingerprint, inspectSnapshot, maintenance, merged, operator, type Slot } from "./rollout";

const cfg = new p.Config();
const stage = p.getStack();
const accounts: Record<string,string> = { dev: "905840579680", production: "009882681002" };
if (stage !== "dev" && stage !== "production") throw new Error("Select dev or production");
const releasePins = merged[stage];
const entryName = stage === "production" ? "inbound.mx.nightmail.dev" : "inbound.mx-lab.dev.nightmail.dev";
const enabled = cfg.getBoolean("enabled") === true;

export async function build(io: typeof operator, recovery = process.env.MX_RECOVERY_SLOT) {
  const state = inspectSnapshot(io.checkpoint(stage));
  if (!enabled) {
    if (state.exists) throw new Error("Refusing to disable a provisioned MX stack; drain before a separate decommission");
    return p.output<string[]>([]);
  }
  if (cfg.require("entryName") !== entryName) throw new Error("The stage MX hostname is permanent");
  const awsCfg = new p.Config("aws");
  if (awsCfg.get("region") !== "us-east-2" ||
      JSON.stringify(awsCfg.getObject("allowedAccountIds")) !== JSON.stringify([accounts[stage]]))
    throw new Error("Pin the Ohio region and the stage's single AWS account before enabling");
  const sources = cfg.getObject<unknown>("entrySmtpSourceCidrs") ?? [];
  if (!Array.isArray(sources) || !sources.every(s => typeof s === "string" && s.endsWith("/32") && isIPv4(s.slice(0, -3))))
    throw new Error("entrySmtpSourceCidrs must list individual IPv4 senders as /32 CIDRs");
  const slots = cfg.getObject<Slot[]>("slots") ?? [];
  io.releases(slots, releasePins);
  if (slots.length !== 2) throw new Error("Exactly two slot releases are required");
  const imageRepo = accounts[stage]+".dkr.ecr.us-east-2.amazonaws.com/nightmail-inbound-mx";
  function validateSlot(s: Slot, i: number) {
    if (stage === "production" && (s.instanceType !== "m7g.xlarge" || !s.imageDigest))
      throw new Error("Production slots need m7g.xlarge and a prebuilt image digest");
    if (s.imageDigest !== undefined && (typeof s.imageDigest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(s.imageDigest)))
      throw new Error("Invalid MX image digest");
    if (!/^[a-f0-9]{40}$/.test(s.revision) || !/^ami-[0-9a-f]{17}$/.test(s.ami) ||
        !["m7g.large","m7g.xlarge"].includes(s.instanceType) || !(s.signingKeyParameter !== undefined
          ? s.tokenParameter === undefined && s.signingKeyParameter === `/nightmail/${stage}/mx/${i ? 'B' : 'A'}/ed25519-seed`
          : typeof s.tokenParameter === 'string' && /^\/[a-zA-Z0-9_./-]+$/.test(s.tokenParameter) && !/\/ed25519-seed$/i.test(s.tokenParameter)) ||
        typeof s.bucket !== "string" || !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(s.bucket) ||
        (s.logApiId !== undefined && !/^[a-z0-9]{10}$/.test(s.logApiId)))
      throw new Error("Invalid MX slot release");
    const api = new URL(s.apiOrigin);
    if (api.protocol !== "https:" || api.origin !== s.apiOrigin) throw new Error("Each slot needs an HTTPS API origin");
  }
  slots.forEach(validateSlot);
  function sameArtifact(a: Slot, b: Slot) {
    if (a.revision === b.revision && a.imageDigest !== b.imageDigest)
      throw new Error("Both slots must use the same image digest for a revision");
  }
  // A first apply may have checkpointed the network before creating either gateway.
  const firstHosts = !state.attachments.some(Boolean) && state.hosts.some(h=>!h);
  if (stage === "production" && firstHosts && slots[0].revision !== slots[1].revision)
    throw new Error("Start both production slots on the same release");
  sameArtifact(slots[0],slots[1]);
  const subscriber = new URL(cfg.require("healthSubscriber"));
  if (!slots.some(s => s.apiOrigin === subscriber.origin) || subscriber.search || subscriber.hash || subscriber.username || subscriber.password)
    throw new Error("healthSubscriber must be a pool API's signed SNS receiver");
  const proof = drill(stage, cfg.require("drillRecipient"), entryName);
  const email = cfg.require("alarmEmail");
  function release(s: Slot, i: number) {
    const zone = i ? "b" : "a", template = io.bootstrap(s.revision);
    if (s.signingKeyParameter && !template.includes("@SIGNING_MODE@")) throw new Error("The pinned gateway must support slot keys");
    if (s.imageDigest && !template.includes("@GATEWAY_IMAGE@"))
      throw new Error("The pinned host bootstrap must support prebuilt MX images");
    const env = { MAILGW_MX_HOSTNAME: entryName, MAILGW_MX_SLOT: zone.toUpperCase(), MAILGW_MX_API_URL: s.apiOrigin,
      ...stagingEnv(s.bucket) };
    const env64 = Buffer.from(Object.entries(env).map(([k,v]) => k+"="+v+"\n").join("")).toString("base64");
    const logId = s.logApiId ?? state.hosts[i]?.outputs?.tags?.MxLogApi;
    const render = (api: string) => ({ ami: s.ami, instanceType: s.instanceType, userData: template
      .replaceAll("@GATEWAY_IMAGE@",s.imageDigest ? imageRepo+"@"+s.imageDigest : "")
      .replaceAll("@REVISION@",s.revision).replaceAll("@ENV64@",env64).replaceAll("@PARAMETER@",s.signingKeyParameter ?? s.tokenParameter!).replaceAll("@SIGNING_MODE@",s.signingKeyParameter ? "ed25519" : "hmac")
      .replaceAll("@LOG_URL@",`https://${api}.execute-api.us-east-2.amazonaws.com/live/${zone}`) });
    return { logId, render };
  }
  const releases = slots.map(release);
  const fingerprints = releases.map(r => r.logId ? fingerprint(r.render(r.logId)) : undefined);
  const changed = changedSlot(state, fingerprints);
  for (const [i,slot] of slots.entries()) if (!state.hosts[i] || changed===i) io.registrationRelease(slot.revision);
  // Inspect only a new or changing pin: a temporarily unavailable peer artifact must not prevent its recovery.
  const checkImages = firstHosts ? [...slots] : changed === undefined ? [] : [slots[changed]];
  const selected = cfg.get("maintenanceSlot");
  if (recovery !== undefined && selected !== undefined && recovery !== selected)
    throw new Error("Name only one slot for MX recovery");
  const auditOnly = process.env.MX_RECOVERY_AUDIT === "1";
  if (auditOnly && (!recovery || selected !== undefined || changed !== undefined ||
      !state.hosts.every(h => h?.id && h.protect) || !state.attachments.every((a,i) => a ? a.id && a.protect : recovery === (i ? "b" : "a"))))
    throw new Error("Audit-only recovery requires two unchanged, protected slots and no maintenance selection");
  const slotIndex = maintenance(state, recovery ?? selected, changed);
  const armed = auditOnly ? undefined : slotIndex;
  const amis = new Set(slots.map(s => s.ami));
  let audit = state.lastRecovery;
  if (recovery !== undefined) {
    const intended = cfg.requireObject<Slot>("recoveryRelease");
    validateSlot(intended,slotIndex!);
    sameArtifact(intended,slots[1-slotIndex!]);
    checkImages.push(intended);
    amis.add(intended.ami);
    io.releases([intended], releasePins);
    const target = release(intended, slotIndex!);
    if (!target.logId) throw new Error("No checkpoint log API for the intended recovery release");
    const bound = fingerprint(target.render(target.logId));
    if (audit?.pending && audit.slot !== recovery) throw new Error("Prove the recovered slot before switching recovery slots");
    if (auditOnly) {
      if (audit?.pending) throw new Error("A pending recovery record already exists; prove it before recording another");
      const time = process.env.MX_RECOVERY_TIME;
      if (!time || !Number.isFinite(Date.parse(time))) throw new Error("Start the audit-only apply with apply.py");
      audit = {slot:recovery,release:bound,time,pending:true};
    } else {
      if (!audit?.pending || audit.release !== bound)
        throw new Error("Recovery requires a previous pending record for this slot and intended release");
      // Pulumi can replace an unprotected resource even when its inputs have not changed.
      const fullyProtected = state.hosts[slotIndex!]?.protect && (!state.attachments[slotIndex!] || state.attachments[slotIndex!]!.protect);
      if (!fullyProtected && fingerprints[slotIndex!] !== audit.release)
        throw new Error(`Recovery slot ${recovery} is unlocked; propose the release in its previous pending record`);
      audit = {...audit,time:new Date().toISOString()};
    }
  } else {
    // An ordinary unlock always verifies its surviving peer. A receipt on a relock can also close recovery.
    const peer = armed !== undefined ? 1-armed :
      audit?.pending && process.env.MX_DELIVERY_COMMAND ? (audit.slot === "a" ? 0 : 1) : undefined;
    if (peer !== undefined) {
      const id = state.hosts[peer]?.id;
      if (!id || !state.group) throw new Error("Cannot identify the slot to verify");
      if (audit?.pending && audit.slot === (peer === 0 ? "a" : "b")) {
        io.peer(accounts[stage], id, state.group, proof.name, Date.parse(audit.time));
        audit = {...audit,pending:false};
      } else {
        io.peer(accounts[stage], id, state.group, proof.name);
      }
    }
  }
  const verified = new Set<string>();
  for (const slot of checkImages) {
    if (!slot.imageDigest) continue;
    const key = slot.revision+"@"+slot.imageDigest;
    if (!verified.has(key)) {
      io.image(imageRepo+"@"+slot.imageDigest,slot.revision);
      verified.add(key);
    }
  }
  for (const id of amis) await verifyAmi(id);
  if (stage === "production") await productionRetention(slots.map(s => s.bucket));
  if (recovery !== undefined && !auditOnly) await p.log.warn(`MX recovery: slot ${recovery} unlocked without a delivery receipt`);
  // First apply and replacement provision hosts without putting them into rotation.
  const detach = process.env.MX_DETACH_SLOT;
  if (detach !== undefined && (selected !== detach || recovery || changed !== undefined ||
      state.attachments[armed!]?.protect || !state.attachments[armed!]?.id))
    throw new Error("A detach requires an unchanged slot unlocked in a preceding update");
  const attach = state.attachments.map((a,i) => {
    if (auditOnly) return !!a?.id;
    const register = process.env[i ? "MX_REGISTER_B" : "MX_REGISTER_A"];
    if (detach && armed === i && register) throw new Error("Cannot attach and detach the same slot");
    return !(detach && armed === i) && (!!(a?.id && changed !== i) || !!register);
  });
  return p.all(create(slots, proof, subscriber, email, sources, releases, attach, io.registration, armed, audit));
}

async function verifyAmi(id: string) {
  // imageOwnerAlias is assigned by EC2, never by the publisher. Look up the exact ID, not the latest by name.
  let ami;
  try {
    ami = await aws.ec2.getAmi({region:"us-east-2", filters:[{name:"image-id",values:[id]}]});
  } catch (cause) {
    throw new Error("Cannot resolve MX AMI "+id, {cause});
  }
  if (ami.id !== id) throw new Error(id+": EC2 returned another AMI");
  if (ami.imageOwnerAlias !== "amazon") throw new Error(id+": owner must be amazon");
  if (ami.architecture !== "arm64") throw new Error(id+": architecture must be arm64");
  if (!/^al2023-ami-(?:minimal-)?2023\.\d+\.\d+(?:\.\d+)?-kernel-[a-z0-9.]+-arm64$/.test(ami.name))
    throw new Error(id+": expected an Amazon Linux 2023 AMI");
  if (ami.state !== "available") throw new Error(id+": image must be available");
}

function create(slots: Slot[], proof: ReturnType<typeof drill>, subscriber: URL, email: string, sources: string[],
  releases: {logId?: string; render: (api: string) => {ami: string; instanceType: string; userData: string}}[], attach:boolean[], registration:typeof operator.registration, armed?: number,
  audit?: ReturnType<typeof inspectSnapshot>["lastRecovery"]) {
  const delivery = new aws.ssm.Document("slot-delivery", { name: proof.name, documentType: "Command", content: proof.content,
    tags: audit ? {MxRecoverySlot:audit.slot,MxRecoveryRelease:audit.release,MxRecoveryTime:audit.time,MxRecoveryPending:String(audit.pending)} : undefined });

  const vpc = new aws.ec2.Vpc("mx", { cidrBlock: "10.84.0.0/24", enableDnsSupport: true, enableDnsHostnames: true });
  const internet = new aws.ec2.InternetGateway("internet", { vpcId: vpc.id });
  const publicRoutes = new aws.ec2.RouteTable("public", { vpcId: vpc.id,
    routes: [{ cidrBlock: "0.0.0.0/0", gatewayId: internet.id }] });
  const zones = slots.map((_, i) => {
    const zone = i ? "b" : "a";
    const subnet = (kind: string, offset: number) => new aws.ec2.Subnet(`${kind}-${zone}`, { vpcId: vpc.id,
      availabilityZone: "us-east-2"+zone, cidrBlock: `10.84.0.${i * 64 + offset}/27` });
    const front = subnet("entry", 0), back = subnet("hosts", 32);
    const publicRoute = new aws.ec2.RouteTableAssociation("public-"+zone, { subnetId: front.id, routeTableId: publicRoutes.id });
    const eip = new aws.ec2.Eip("entry-"+zone, { domain: "vpc" }, { protect: true });
    const natIp = new aws.ec2.Eip("egress-"+zone, { domain: "vpc" });
    const nat = new aws.ec2.NatGateway("egress-"+zone, { allocationId: natIp.id, subnetId: front.id }, { dependsOn: [publicRoute] });
    const routes = new aws.ec2.RouteTable("hosts-"+zone, { vpcId: vpc.id,
      routes: [{ cidrBlock: "0.0.0.0/0", natGatewayId: nat.id }] });
    const privateRoute = new aws.ec2.RouteTableAssociation("hosts-"+zone, { subnetId: back.id, routeTableId: routes.id });
    return { zone, ip: `10.84.0.${i * 64 + 42}`, logIp: `10.84.0.${i * 64 + 43}`, front, back, eip, routes, publicRoute, privateRoute };
  });

  const nlbSg = new aws.ec2.SecurityGroup("entry", { vpcId: vpc.id });
  const hostSg = new aws.ec2.SecurityGroup("hosts", { vpcId: vpc.id });
  const rule = (name: string, sg: aws.ec2.SecurityGroup, type: string, port: number, peer?: aws.ec2.SecurityGroup, protocol = "tcp") =>
    new aws.ec2.SecurityGroupRule(name, { type, securityGroupId: sg.id, protocol, fromPort: port, toPort: port,
      ...(peer ? { sourceSecurityGroupId: peer.id } : { cidrBlocks: ["0.0.0.0/0"] }) });
  if (sources.length > 0) {
    new aws.ec2.SecurityGroupRule("entry-smtp-in", { type: "ingress", securityGroupId: nlbSg.id,
      protocol: "tcp", fromPort: 25, toPort: 25, cidrBlocks: sources });
  }
  rule("entry-smtp-out", nlbSg, "egress", 25, hostSg);
  rule("entry-health-out", nlbSg, "egress", 8080, hostSg);
  rule("hosts-smtp", hostSg, "ingress", 25, nlbSg);
  rule("hosts-health", hostSg, "ingress", 8080, nlbSg);
  const egress = [rule("hosts-https", hostSg, "egress", 443),
    rule("hosts-dns-udp", hostSg, "egress", 53, undefined, "udp"), rule("hosts-dns-tcp", hostSg, "egress", 53)];

  const lb = new aws.lb.LoadBalancer("entry", { loadBalancerType: "network", internal: false, ipAddressType: "ipv4",
    securityGroups: [nlbSg.id], enableCrossZoneLoadBalancing: true,
    subnetMappings: zones.map(z => ({ subnetId: z.front.id, allocationId: z.eip.id })) },
    { dependsOn: zones.map(z => z.publicRoute) });
  const tg = new aws.lb.TargetGroup("smtp", { vpcId: vpc.id, protocol: "TCP", port: 25, targetType: "instance",
    preserveClientIp: "true", proxyProtocolV2: false, deregistrationDelay: 120, connectionTermination: false,
    targetHealthStates: [{ enableUnhealthyConnectionTermination: false, unhealthyDrainingInterval: 120 }],
    healthCheck: { protocol: "HTTP", port: "8080", path: "/health", matcher: "200",
      interval: 10, timeout: 5, healthyThreshold: 2, unhealthyThreshold: 2 } });
  const listener = new aws.lb.Listener("smtp", { loadBalancerArn: lb.arn, protocol: "TCP", port: 25, tcpIdleTimeoutSeconds: 350,
    defaultActions: [{ type: "forward", targetGroupArn: tg.arn }] });

  const stageGrant = staging(vpc, hostSg, zones.map(z => z.routes));
  const logs = hostLogs(stage, vpc, hostSg, zones);
  const hosts = zones.map((z,i) => {
    const { ami, instanceType, signingKeyParameter, tokenParameter, bucket } = slots[i];
    const role = new aws.iam.Role("gateway-"+z.zone, { assumeRolePolicy: JSON.stringify({ Version: "2012-10-17", Statement: [
      { Effect: "Allow", Action: "sts:AssumeRole", Principal: { Service: "ec2.amazonaws.com" } }] }) });
    const profile = new aws.iam.InstanceProfile("gateway-"+z.zone, { role: role.name }, { protect: true });
    const keyAccess = new aws.iam.RolePolicy("read-api-key-"+z.zone, { role: role.name, policy: JSON.stringify({
      Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "ssm:GetParameter",
        Resource: `arn:aws:ssm:us-east-2:${accounts[stage]}:parameter${signingKeyParameter ?? tokenParameter}` }] }) });
    const storage = stageGrant(z.zone, bucket, role);
    if (slots[i].imageDigest) storage.push(new aws.iam.RolePolicy("pull-image-"+z.zone, { role: role.name,
      policy: JSON.stringify({Version:"2012-10-17",Statement:[
        {Effect:"Allow",Action:"ecr:GetAuthorizationToken",Resource:"*"},
        {Effect:"Allow",Action:["ecr:BatchGetImage","ecr:GetDownloadUrlForLayer","ecr:BatchCheckLayerAvailability"],
          Resource:`arn:aws:ecr:us-east-2:${accounts[stage]}:repository/nightmail-inbound-mx`},
      ]}) }));
    const release = releases[i];
    const logId = p.output(release.logId ?? logs.apiId);
    const desired = logId.apply(release.render);
    const host = new aws.ec2.Instance("mx-"+z.zone, { ami, instanceType, iamInstanceProfile: profile.name,
      subnetId: z.back.id, privateIp: z.ip, associatePublicIpAddress: false, vpcSecurityGroupIds: [hostSg.id],
      rootBlockDevice: { encrypted: true, volumeType: "gp3", volumeSize: 48, deleteOnTermination: true },
      metadataOptions: { httpEndpoint: "enabled", httpTokens: "required", httpPutResponseHopLimit: 1, httpProtocolIpv6: "disabled" },
      userDataReplaceOnChange: true,
      userData: desired.apply(d => d.userData),
      tags: { Name: `nightmail-mx-${stage}-${z.zone}`, MxRelease: desired.apply(fingerprint), MxLogApi: logId },
    }, { deleteBeforeReplace: true, replaceOnChanges: ["tags.MxRelease"],
      protect: armed !== i, dependsOn: [delivery, z.privateRoute, ...egress, keyAccess, ...storage, logs.ready] });
    // Check at the actual provider operation, including an engine-requested replacement, never just at preview.
    const ready: p.ResourceHookFunction = ({newInputs}) => registration(accounts[stage],newInputs?.targetId,proof.name,
      process.env[i ? "MX_REGISTER_B" : "MX_REGISTER_A"]);
    if (attach[i]) new aws.lb.TargetGroupAttachment("mx-"+z.zone, { targetGroupArn: tg.arn, targetId: host.id, port: 25 }, { dependsOn: [delivery, listener], protect: armed !== i, hooks:{beforeCreate:[ready],beforeUpdate:[ready]} });
    return host;
  });
  const { sampler, topic } = sampleTargets(stage, subscriber, hosts, tg);
  forwardMinutes(stage, topic, logs.groups);
  monitor(stage, email, hosts, logs.groups, lb, tg, sampler);
  return zones.map(z => z.eip.publicIp);
}
export function outputs(addresses: p.Output<string[]>) {
  return {
    addresses, entryName, dnsRecords: addresses.apply(ips => ips.map(ip => `${entryName}. 300 IN A ${ip}`)),
    customerRecord: `MX 10 ${entryName}.`,
    targetHealthTopicArn: enabled ? `arn:aws:sns:us-east-2:${accounts[stage]}:nightmail-mx-${stage}-target-health` : undefined,
    ownerSteps: (stage === "production" ? "Create the mx.nightmail.dev zone and delegate it at the parent. " : "") +
      "Provision TLS and the API SecureString, confirm SNS, publish both A records and set both PTRs. Verify six-day staging before admitting any domain.",
  };
}
