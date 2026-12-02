// Evaluate the last checkpoint before registering any AWS resources, including on an off update.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export type Slot = { revision: string; ami: string; instanceType: string; apiOrigin: string; tokenParameter?: string; signingKeyParameter?: string;
  bucket: string; imageDigest?: string; logApiId?: string };
type Resource = { type: string; urn: string; id?: string; delete?: boolean; protect?: boolean; outputs?: { tags?: Record<string,string> } };
export type Snapshot = { version: number; deployment: { resources?: Resource[]; pending_operations?: unknown[] } };
export type MergePins = { recording: string | null; records: string | null };
// Both recording and structured records are present at this merged dev release.
const devRelease = "fe220ca1a8db450ebc75594c0623e6707cdff2dc";
export const merged = {
  dev: { recording: devRelease, records: devRelease },
  production: { recording: null, records: null },
} satisfies Record<"dev" | "production", MergePins>;
const sha = /^[0-9a-f]{40}$/;
export const digest = (s: string) => createHash("sha256").update(s).digest("hex");
const git = (...args: string[]) => execFileSync("git", args, { encoding: "utf8" }).trimEnd();
export function releaseFloor(slots: Slot[], pins: MergePins, ancestor: (base: string, tip: string) => boolean) {
  for (const [feature, commit] of Object.entries(pins)) {
    if (!commit || !sha.test(commit) || !ancestor(commit, "origin/dev"))
      throw new Error("MX enable blocked until the recording probe and structured records have reviewed merge commits on dev: "+feature);
    for (const slot of slots) if (!sha.test(slot.revision) || !ancestor(commit, slot.revision) || !ancestor(slot.revision, "origin/dev"))
      throw new Error("A gateway pin is not a reviewed dev descendant of "+feature);
  }
}

export function inspectSnapshot(snapshot: Snapshot) {
  const deployment = snapshot?.deployment;
  if (snapshot?.version !== 3 || !deployment || typeof deployment !== "object" || Array.isArray(deployment) ||
      (deployment.resources !== undefined && !Array.isArray(deployment.resources)) ||
      (deployment.pending_operations !== undefined && (!Array.isArray(deployment.pending_operations) || deployment.pending_operations.length !== 0)))
    throw new Error("MX requires a complete Pulumi v3 checkpoint with no pending operations");
  const entries = deployment.resources ?? [];
  if (entries.some(r => !r || typeof r.type !== "string" || typeof r.urn !== "string"))
    throw new Error("Invalid MX checkpoint resource");
  const resources = entries.filter(r => r.type.startsWith("aws:"));
  if (resources.some(r => r.delete)) throw new Error("Finish reconciling the pending replacement before a rollout");
  function resource(type: string, name: string) {
    return resources.find(r => r.type === type && r.urn.endsWith("::"+name));
  }
  const tags = resource("aws:ssm/document:Document","slot-delivery")?.outputs?.tags;
  let lastRecovery;
  if (tags && ("MxRecoverySlot" in tags || "MxRecoveryTime" in tags || "MxRecoveryRelease" in tags || "MxRecoveryPending" in tags)) {
    const recovery = tags.MxRecoverySlot;
    if ((recovery !== "a" && recovery !== "b") || !Number.isFinite(Date.parse(tags.MxRecoveryTime)) ||
        !["true","false"].includes(tags.MxRecoveryPending)) throw new Error("Invalid MX recovery checkpoint");
    const release = tags.MxRecoveryRelease;
    if (release !== undefined && !/^[a-f0-9]{64}$/.test(release)) throw new Error("Invalid MX recovery release in checkpoint");
    lastRecovery = {slot:recovery, release, time:tags.MxRecoveryTime, pending:tags.MxRecoveryPending === "true"};
  }
  return { lastRecovery, exists: resources.length > 0, group: resource("aws:lb/targetGroup:TargetGroup","smtp")?.id,
    attachments: ["a","b"].map(z => resource("aws:lb/targetGroupAttachment:TargetGroupAttachment","mx-"+z)),
    hosts: ["a","b"].map(z => resource("aws:ec2/instance:Instance","mx-"+z)) };
}

export type Expected = { ami: string; instanceType: string; userData: string };
export function fingerprint(s: Expected) {
  return digest(JSON.stringify([s.ami, s.instanceType, s.userData]));
}
export function changedSlot(state: ReturnType<typeof inspectSnapshot>, proposed: (string | undefined)[]) {
  const changes = state.hosts.map((host,i) => !host || !proposed[i] || proposed[i] !== host.outputs?.tags?.MxRelease);
  if (!state.hosts.some(Boolean)) return undefined; // first provisioning
  if (!state.attachments.some(Boolean) && state.hosts.some(h=>!h) &&
      state.hosts.every((h,i)=>!h || !changes[i])) return undefined; // resume interrupted closed provisioning
  if (changes.every(Boolean)) throw new Error("Refusing a change to both MX slots; roll one at a time");
  const i = changes.indexOf(true);
  if (i < 0) return undefined;
  if (!state.hosts[1-i]?.id || !state.group) throw new Error("Cannot identify the surviving target");
  return i;
}

// Unlocking is a separate, checkpointed update. The other target and attachment must already be protected.
export function maintenance(state: ReturnType<typeof inspectSnapshot>, armed: string | undefined, changed: number | undefined) {
  if (armed !== undefined && armed !== "a" && armed !== "b") throw new Error("Invalid maintenance slot");
  if (armed === undefined) {
    if (changed !== undefined) throw new Error("Arm the changing slot before replacing it");
    return undefined;
  }
  const i = armed === "a" ? 0 : 1, peer = 1-i;
  if (!state.hosts[peer]?.id || !state.group || !state.hosts[peer]?.protect || !state.attachments[peer]?.protect)
    throw new Error("Lock the surviving host and attachment in their own update first");
  if (changed !== undefined && (changed !== i || state.hosts[i]?.protect || state.attachments[i]?.protect))
    throw new Error("Only the previously unlocked slot may be replaced");
  return i;
}

const canary = readFileSync(new URL("./host/delivery.py", import.meta.url), "utf8");
export function drill(stage: string, recipient: string, entry: string) {
  if (!/^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+$/.test(recipient)) throw new Error("Set the dedicated synthetic drill mailbox");
  const content = JSON.stringify({ schemaVersion: "2.2", description: "Verify one synthetic delivery on this MX instance",
    parameters:{mode:{type:"String",allowedValues:["peer","prove","check"],default:"peer"}},
    mainSteps: [{ action: "aws:runShellScript", name: "deliver", inputs: { timeoutSeconds: "60",
      runCommand: [`set -eu\n/usr/bin/python3 -I - '${entry}' '${recipient}' '{{mode}}' <<'PY'\n${canary}\nPY`] } }] });
  return { content, name: "nightmail-mx-"+stage+"-delivery-"+digest(content).slice(0,16) };
}
type Receipt = { Status?: string; ResponseCode?: number; InstanceId?: string; DocumentName?: string;
  ExecutionEndDateTime?: string; StandardOutputContent?: string };
export function verifyPeer(id: string, doc: string, target: {Target?: {Id?: string}; TargetHealth?: {State?: string}} | undefined,
  receipt: Receipt, now: number, after = 0) {
  if (target?.Target?.Id !== id || target.TargetHealth?.State !== "healthy") throw new Error("Surviving target is not healthy");
  verifyDelivery(id,doc,receipt,now,after,15*60000);
}
export function verifyDelivery(id:string, doc:string, receipt:Receipt, now:number, after:number, maxAge:number, marker="slot delivery accepted") {
  const ended = Date.parse(receipt.ExecutionEndDateTime ?? "");
  const age = now - ended;
  if (receipt.InstanceId !== id || receipt.DocumentName !== doc || receipt.Status !== "Success" || receipt.ResponseCode !== 0 ||
      receipt.StandardOutputContent?.trim() !== marker || !(age >= 0 && age <= maxAge && ended >= after))
    throw new Error("A recent successful, direct delivery on the current instance is required");
}

// Read the immutable manifest and config using the operator's pre-authenticated registry session.
export function verifyImage(reference: string, revision: string, inspect = (mode: string, ref: string) =>
  JSON.parse(execFileSync("skopeo", ["inspect",mode,"docker://"+ref], {encoding:"utf8"}))) {
  const manifest = inspect("--raw",reference);
  if (manifest.schemaVersion !== 2 || !manifest.config?.digest || !Array.isArray(manifest.layers) || manifest.manifests)
    throw new Error("Pin the single-platform MX image manifest, not a multi-platform index");
  const config = inspect("--config",reference);
  if (config.os !== "linux" || config.architecture !== "arm64" || config.config?.Labels?.["org.opencontainers.image.revision"] !== revision)
    throw new Error("MX image must be linux/arm64 with the pinned revision label");
}

const aws = (...args: string[]) => JSON.parse(execFileSync("aws", [...args,"--region","us-east-2","--output","json","--no-cli-pager"],
  { encoding:"utf8",timeout:15000 }));
export const operator = {
  registrationRelease(rev:string) {
    if (!git("show",rev+":gateway/mailgw/src/mx/listen.rs").includes('"config_fresh":'))
      throw new Error("The pinned gateway must report fresh config before target registration");
  },
  registration(account:string, id:string, document:string, command:string|undefined) {
    if (!command || !/^[0-9a-f-]{36}$/i.test(command) || !/^i-[0-9a-f]{17}$/.test(id))
      throw new Error("A new attachment requires this slot’s readiness command");
    if (aws("sts","get-caller-identity").Account !== account) throw new Error("Expected credentials for the MX stage account");
    const receipt = aws("ssm","get-command-invocation","--command-id",command,"--instance-id",id);
    const boot=/^slot delivery accepted ([0-9a-f]{64})$/.exec(receipt.StandardOutputContent?.trim() ?? "")?.[1];
    if (!boot) throw new Error("Registration requires a direct proof from this gateway process");
    const prove=()=>verifyDelivery(id,document,receipt,Date.now(),0,90000,"slot delivery accepted "+boot);
    prove();
    const check=aws("ssm","send-command","--document-name",document,"--instance-ids",id,"--parameters","mode=check").Command.CommandId;
    execFileSync("aws",["ssm","wait","command-executed","--command-id",check,"--instance-id",id,"--region","us-east-2"],{timeout:75000});
    const current=aws("ssm","get-command-invocation","--command-id",check,"--instance-id",id);
    verifyDelivery(id,document,current,Date.now(),Date.parse(receipt.ExecutionEndDateTime),15000,"slot ready "+boot);
    prove();
  },
  image: verifyImage,
  checkpoint(stack: string, read = (args: string[]) => execFileSync("pulumi", args,
    { encoding: "utf8", maxBuffer: 32*1024*1024 })): Snapshot {
    // No refresh, decryption or state writes. An unreadable checkpoint is never mistaken for an empty one.
    return JSON.parse(read(["stack","export","--stack",stack,"--non-interactive"]));
  },
  releases(slots: Slot[], pins: MergePins) {
    releaseFloor(slots, pins, (base, tip) => {
      try { git("merge-base","--is-ancestor",base,tip); return true; } catch { return false; }
    });
  },
  bootstrap(rev: string) { return git("show",rev+":mx-infra/host/cloud-init.sh"); },
  peer(account: string, id: string, group: string, document: string, after?: number) {
    if (aws("sts","get-caller-identity").Account !== account) throw new Error("Expected credentials for the MX stage account");
    const command = process.env.MX_DELIVERY_COMMAND;
    if (!command || !/^[0-9a-f-]{36}$/i.test(command)) throw new Error("Supply the surviving slot's MX_DELIVERY_COMMAND receipt");
    const receipt = aws("ssm","get-command-invocation","--command-id",command,"--instance-id",id);
    const health = aws("elbv2","describe-target-health","--target-group-arn",group,"--targets","Id="+id+",Port=25");
    verifyPeer(id, document, health.TargetHealthDescriptions?.[0], receipt, Date.now(), after);
  },
};
