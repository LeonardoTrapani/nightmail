// Compare the producer's working-tree contract with the model actually installed by logs.ts.
// No git refs, network, cloud credentials, or separately maintained list of expected wire paths.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { Validator, type Schema } from "jsonschema";

const here = new URL("./", import.meta.url);
const gateway = new URL("../gateway/", here);
const contract: Record<string,string[]> = JSON.parse(readFileSync(new URL("mailgw/src/mx/records.schema.json",gateway),"utf8"));
delete contract._; // producer's format description
const schema = JSON.parse(execFileSync("python3",["-IB","intake.py"],{cwd:here, encoding:"utf8"}));
const alternatives: Schema[] = schema.properties.logEvents.items.properties.fact.oneOf;
const paths: Record<string,string[]> = {};
// Only the shipper supplies these fields. Everything else in each versioned model belongs to F1.
const added: Record<string,string[]> = {
  MX_SESSION:["message"],
  MX_MESSAGE:["message","ack_clock_known","clock_error_ms","scanAttempted","spamNotScanned","commitFailed"],
  MX_HOST:["message","os_clock_error_ms","ack_clock_known","unplanned_restart","illegal_5xx"],
};
function walk(path: string, model: Schema, extra: string[] = []) {
  if (model.anyOf) {
    const nonNull = model.anyOf.filter(s => s.type !== "null");
    assert.equal(nonNull.length,1,path);
    return walk(path,nonNull[0],extra);
  }
  if (model.items) {
    assert.ok(!Array.isArray(model.items),path);
    return walk(path+"[]",model.items);
  }
  if (model.type !== "object") return;
  assert.equal(model.additionalProperties,false,path+" must be closed");
  if (model.patternProperties) return; // histogram keys are values from the reason registry
  assert.ok(model.properties && Array.isArray(model.required),path+" must declare its fields");
  const keys = Object.keys(model.properties).filter(k => !extra.includes(k)).sort();
  const required = path === "MX_HOST.minutes[]" ? keys.filter(k => !["checks","staged_unconfirmed"].includes(k)) : keys;
  assert.deepEqual(model.required.filter(k => !extra.includes(k)).sort(),required,path+" has optional wire fields");
  if (paths[path]) assert.deepEqual(keys,paths[path],path+" differs between budgets");
  paths[path] = keys;
  for (const k of keys) walk(path+"."+(["MX_HOST.budgets","MX_HOST.minutes[].checks"].includes(path) ? "*" : k),model.properties[k]);
}
for (const model of alternatives) {
  if (model.oneOf) { // unversioned legacy diagnostics
    assert.equal(model.additionalProperties,false);
    assert.ok(!Object.hasOwn(model.properties!,"timestamp"),"complete wire rows must not match the old projection");
    continue;
  }
  const code = model.properties?.code.enum?.[0];
  // The intake also accepts already-spooled, complete heartbeats from before operator rules.
  // Compare the current producer only; the previous shape is exercised through both paths below.
  if (code === "MX_HOST" && !model.properties!.config_ms && !model.properties!.levers) continue;
  assert.ok(added[code] && !paths[code],"unknown or duplicate versioned record: "+code);
  for (const key of added[code]) assert.ok(Object.hasOwn(model.properties!,key),"missing enrichment: "+code+"."+key);
  walk(code,model,added[code]);
}
for (const path of new Set([...Object.keys(contract),...Object.keys(paths)])) {
  assert.deepEqual(paths[path],contract[path]?.slice().sort(),"gateway/intake record shape differs: "+path);
}

// Regenerate from the actual intake model, never from the producer's file.
const snapshot = new URL("intake-shape.json",here);
const sortedPaths = Object.fromEntries(Object.keys(paths).sort().map(path => [path,paths[path]]));
if (process.argv.includes("--write-shape")) writeFileSync(snapshot,JSON.stringify(sortedPaths,null,2)+"\n");
const accepted = JSON.parse(readFileSync(snapshot,"utf8"));
for (const path of new Set([...Object.keys(paths),...Object.keys(accepted)])) {
  assert.deepEqual(accepted[path],paths[path],"stale intake-shape.json: "+path);
}

const reasonSource = readFileSync(new URL("core/src/reason.rs",gateway),"utf8");
const recordSource = readFileSync(new URL("mailgw/src/mx/records.rs",gateway),"utf8");
function vocabulary(source: string, name: string) {
  const impl = source.split("impl "+name+" {")[1].split("\n}")[0];
  return [...impl.matchAll(/Self::\w+ => "([a-z_]+)"/g)].map(m => m[1]).sort();
}
const stages = vocabulary(reasonSource,"Stage"), writes = vocabulary(recordSource,"Written");
const registry = reasonSource.split("reasons! {")[1].split("\n}")[0];
const reasons = [...registry.matchAll(/^\s*\w+\s*=\s*"([a-z0-9_]+)",/gm)].map(m => m[1]).sort();
const sessionModel = alternatives.find(m => m.properties?.code.enum?.[0] === "MX_SESSION")!;
assert.deepEqual(sessionModel.properties!.reason.anyOf![0].enum,reasons,"gateway/intake reason registry differs");

for (const model of alternatives.filter(m => ["MX_SESSION","MX_MESSAGE"].includes(m.properties?.code.enum?.[0]))) {
  assert.deepEqual(model.properties!.stage.enum,stages,"gateway/intake Stage vocabulary differs");
  assert.deepEqual(model.properties!.write_state.enum,writes,"gateway/intake Written vocabulary differs");
}

// Independent wire examples. Use different values in every minute and timing so projection cannot swap fields.
const common = {timestamp:"2026-11-30T12:34:56.123456Z",level:"INFO",v:1,slot:"A",boot_id:"ba".repeat(16),seq:350};
const answer = {session:30,stage:"eod",reply_code:550,reply_class:5,reason:"official_virus",write_state:"written",close_reason:null};
const illegal = "rcpt/550:lookup_timeout:written";
// A 452 at DATA never started a body. It contributes a sampled session, not a message or a scan attempt.
const session = {...common,...answer,code:"MX_SESSION",stage:"data",reply_class:4,reply_code:452,reason:"upload_ip",
  weight:1000,refusals:["unclaimed","rcpt_limit","upload_ip"],commands:6,mail_n:1,rcpt_n:3,data_n:1,accepted_n:0,
  reply_counts:{"rcpt/550:unclaimed:written":1,"rcpt/452:rcpt_limit:written":1,"data/452:upload_ip:written":1},session_ms:10,incomplete_stages:["tls_wait"],connect_ms:1,greeting_ms:2,tls_wait_ms:3,tls_ms:null};
const message = {...common,...answer,code:"MX_MESSAGE",body_bytes:42,rcpt_n:2,rcpt_kept:null,store_tries:0,commit_tries:0,
  store_state:null,commit_state:null,last_rpc_reason:null,spool_reason:null,verdicts:null,
  check_causes:["rspamd_skipped"],incomplete_stages:[],
  ...Object.fromEntries(contract.MX_MESSAGE.filter(key => key.endsWith("_ms")).map((key,i) => [key,10+i]))};
const minutes = Array.from({length:9}, (_,i) => ({at:`2026-11-30T12:0${i}:00Z`,closed:i<8,gap_minutes:i,
  sessions_started:10+i,sessions_ended:9+i,messages_started:8+i,messages_ended:7+i,accept_errors:i,lookup_hits:13+i,
  checks:Object.fromEntries(["spf","dkim","dmarc","spam","virus"].map((name,c) => [name,{reached:i+8,not_evaluated:c}])),
  staged_unconfirmed:i,lookup_misses:3+i,replies:{[illegal]:i+1},sessions_without_body:{unclaimed:6+i,upload_ip:6+i,no_transaction:4+i},sampled_out:{upload_ip:3+i,no_transaction:i}}));
const host = {...common,code:"MX_HOST",ready:false,reasons:["commit","drained"],final:true,probe_state:null,probe_age_s:null,probe_ms:null,
  budgets:Object.fromEntries(contract["MX_HOST.budgets"].map((key,i) => [key,{used:i+1,limit:null}])),
  in_flight:{sessions:7,data:4,checks:2,commits:1},minutes,minutes_lost:5,clock_steps_back:3,sampling:{first:60,every:1000},
  log:{queued:7,dropped_lines:6,dropped_heartbeats:5,write_errors:4},uptime_s:73,clock_error_ms:null,
  config_version:37,config_age_s:45,config_ms:123,config_reason:"config_signature",config_stale:true,
  levers:{drain:true,networks:4,domains:2},cert_days:-2};
const oldMinutes = minutes.map(({checks,staged_unconfirmed,...rest}) => rest);
const verdicts = {spf:"PASS",dkim:"GRAY",dmarc:"FAIL",spam:"PROCESSING_FAILED",virus:"PASS"};
const allReasons = Object.fromEntries(reasons.map((reason,i) => [reason,i+1]));
const allReplies = Object.fromEntries(reasons.map((reason,i) => [`rcpt/451:${reason}:failed`,i+1]));
// Check each auth cause in a message of its own. Both complete records and legacy diagnostics must
// retain it through the shipper and validate against their respective intake models.
const authCauses = ["spf_deadline","dkim_deadline","dmarc_deadline","dns_error","dns_timeout",
  "auth_bytes_ip","auth_bytes_net","auth_bytes_global","dkim_worker"];
const wire = [session,message,host,{...message,verdicts},{...host,log:null,slot:null,
  minutes:[{...minutes[8],sessions_without_body:allReasons,sampled_out:allReasons,replies:allReplies}]},
  {...session,stage:"command",reply_code:221,reply_class:2,reason:"quit",refusals:[],commands:1,mail_n:0,rcpt_n:0,data_n:0,reply_counts:{"command/221:quit:written":1}},
  {...message,body_bytes:0,commit_tries:1,commit_state:"refused"},
  {...message,commit_tries:1,commit_state:null,reason:"commit_timeout"},
  ...stages.map((stage,i) => ({...session,stage,write_state:writes[i % writes.length]})),
  ...authCauses.flatMap(cause => [{...message,check_causes:[cause]}, {code:"MX_MESSAGE",check_causes:[cause]}])];
// Put Docker part 1 at physical row 256, then resume from the in-memory read position.
// The on-disk cursor still points at a complete row, including when replay starts after a crash.
const largeHost = {...host,minutes:minutes.map(m => ({...m,replies:allReplies}))};
const invalidHost = {...host,minutes:[...minutes,minutes[8]]};
const unsafe = {...host,minutes:[{...minutes[0],replies:{"rcpt/550:private_text:written":12},
  sessions_without_body:{private_text:3,conn_ip:2},sampled_out:{private_text:1}}]};
const invalidSessions = [["private_text"],["no_transaction"],["upload_ip","upload_ip"]].map(refusals => ({...session,refusals}));
const skipCauses = ["rspamd_skipped","rspamd_error","rspamd_oversize","rspamd_unreadable","rspamd_soft_reject","rspamd_action"];
const scannerEvents = [
  ...skipCauses.map(reason => ({...message,check_causes:[reason,reason]})),
  {...message,check_causes:["clamd_limit"]},
  {message:"MX_SPAM_NOT_SCANNED",reason:"rspamd_skipped"}, // unlabelled F1 diagnostic; might be a probe
  {...message,id:"probe"},
];
const project = `import json, sys
from ship import project, clock_quality, heartbeat
facts = [project(event) for event in json.load(sys.stdin)]
for fact in facts:
    if fact and fact["code"] == "MX_HOST":
        heartbeat(fact, "new", {"boot":"old","container":"previous"}, None, {"at":1,"clock_error_ms":75,"ack_clock_known":True}, 1)
    elif fact and fact["code"] == "MX_MESSAGE":
        clock_quality(fact, {"at":1,"clock_error_ms":75,"ack_clock_known":True}, 1)
print(json.dumps(facts))`;
const projected = JSON.parse(execFileSync("python3",["-B","-c",project],{cwd:new URL("host/",here),
  input:JSON.stringify([...wire,unsafe,invalidHost,{...message,boot_id:"no"}, {...message,v:2}, ...scannerEvents,...invalidSessions]),encoding:"utf8"}));
const validator = new Validator();
const valid = (fact: unknown) => validator.validate({logEvents:[{timestamp:1,fact}]},schema).valid;
for (const [i,record] of wire.entries()) {
  const fact = projected[i];
  const label = record.code + ("check_causes" in record ? " " + record.check_causes.join(",") : "");
  assert.ok(fact,"projector dropped "+label);
  assert.deepEqual(Object.fromEntries(Object.keys(record).map(key => [key,fact[key]])),record,"wire projection differs: "+label);
  assert.ok(valid(fact),"intake rejected projected "+label);
}
// Both slots can roll independently, with older complete journal rows still waiting to ship.
const {config_ms, config_reason, config_stale, levers, ...previousHost} = {...host,reasons:["commit"]};
const hostSamples = [{...previousHost,probe_state:"db_write_failed",probe_ms:23,probe_age_s:2}, {...host,reasons:["config_pending"],config_ms:null,config_reason:null,config_stale:false},
  {...host,reasons:["drain_probes"],levers:{drain:false,networks:0,domains:0}}];
const partialHost = {...previousHost,config_stale:true};
const invalidConfig = {...host,config_reason:"not_reported_by_the_gateway"};
const hostFacts = JSON.parse(execFileSync("python3",["-B","-c",project],{cwd:new URL("host/",here),
  input:JSON.stringify([...hostSamples,partialHost,invalidConfig]),encoding:"utf8"}));
for (const [i, record] of hostSamples.entries()) {
  assert.ok(hostFacts[i] && valid(hostFacts[i]), "complete old and new heartbeat projections reach intake");
  assert.deepEqual(Object.fromEntries(Object.keys(record).map(key => [key,hostFacts[i][key]])),record,"heartbeat projection changed a measurement");
}
assert.ok(!Object.hasOwn(hostFacts[0],"levers"), "a previous heartbeat made no lever observation");
assert.deepEqual(hostFacts.slice(hostSamples.length),[null,null],"projector accepted incomplete or unrecognized config evidence");
for (const record of [partialHost,invalidConfig]) assert.ok(!valid({...record,message:host.code}),"intake accepted invalid config evidence");
const oldHost = {...previousHost,minutes:oldMinutes};
const [oldProjected] = JSON.parse(execFileSync("python3",["-B","-c",project],{cwd:new URL("host/",here),input:JSON.stringify([oldHost]),encoding:"utf8"}));
assert.deepEqual(oldProjected?.minutes,oldMinutes,"older gateways keep reporting without the new counters");
assert.ok(valid({...oldHost,message:"MX_HOST"}),"already queued older heartbeat is still accepted");
assert.equal(projected[2].os_clock_error_ms,75,"shipper reports the contemporary OS clock separately from the gateway clock");
const forward = (rows: unknown[]) => JSON.parse(execFileSync("python3",["-B","-c",`
import base64,gzip,json,sys,os
from unittest.mock import Mock
sys.modules['boto3'] = Mock()
from minutes import handler
rows=json.load(sys.stdin)
os.environ.update(TOPIC='fixture', GROUPS=json.dumps({'/fixture/b':'B'}))
events=[{'message':json.dumps(row)} for row in rows]
data=base64.b64encode(gzip.compress(json.dumps({'messageType':'DATA_MESSAGE','logGroup':'/fixture/b','logEvents':events}).encode())).decode()
handler({'awslogs':{'data':data}},None)
calls=sys.modules['boto3'].client.return_value.publish.call_args_list
print(json.dumps([json.loads(c.kwargs['Message']) for c in calls]))
`],{cwd:new URL("monitor/",here),env:{...process.env,PYTHONPATH:new URL("host/",here).pathname},input:JSON.stringify(rows),encoding:"utf8",maxBuffer:2*1024*1024}));
const forwarded = forward([projected[0],projected[2],oldProjected]);
assert.deepEqual(forwarded.flatMap((r:any) => r.minutes),[...minutes,...oldMinutes],"only host minutes are forwarded, with every bucket intact");
assert.equal(forwarded.length,2,"an ordinary heartbeat carries all its minutes in one delivery");
for (const r of forwarded) {
  assert.deepEqual([r.code,r.slot,r.boot_id,r.seq,r.at,r.host.clock_error_ms],["MX_HOST_MINUTES","B",host.boot_id,host.seq,host.timestamp,75]);
  assert.ok(!("sampling" in r.host) && !("log" in r.host) && !("message" in r.host));
}
const manyReplies = Object.fromEntries(reasons.flatMap(reason => stages.map(stage => [stage+"/451:"+reason+":written",1234567890123])).slice(0,512));
const manyReasons = Object.fromEntries(reasons.map(reason => [reason,1234567890123]));
const fullMinutes = minutes.map(m => ({...m,replies:manyReplies,sessions_without_body:manyReasons,sampled_out:manyReasons}));
const split = forward([{...projected[2],minutes:fullMinutes}]);
assert.ok(split.length>1 && split.every((r:unknown) => Buffer.byteLength(JSON.stringify(r))<=256*1024),"large heartbeats fit SNS deliveries");
assert.deepEqual(split.flatMap((r:any) => r.minutes),fullMinutes,"every large minute arrives intact");
assert.equal(projected[2].unplanned_restart,true,"versioned boot change must mark unplanned restart");
assert.equal(projected[6].commitFailed,true,"versioned refused commit must signal failure");
assert.equal(projected[7].commitFailed,true,"versioned commit attempt with null state must signal failure");
assert.equal(projected[1].commitFailed,undefined,"null state without an attempt must stay quiet");
// What the previous shipper sent: v survived; wire timestamp, level and producer-only fields did not.
const oldFacts = [
  {code:"MX_HOST",v:1,slot:"B",seq:12,boot_id:host.boot_id,minutes:[{replies:{"rcpt/550:unclaimed:written":1}}],ack_clock_known:false},
  {code:"MX_SESSION",v:1,seq:13,stage:"data",reason:"upload_ip",reply_counts:{"data/452:upload_ip:written":1}},
  {code:"MX_MESSAGE",v:1,seq:14,commit_tries:1,commit_state:"refused",commitFailed:true,clock_error_ms:null,ack_clock_known:false},
];
for (const old of oldFacts) {
  assert.ok(valid({...old,message:old.code}),"previous shipper projection rejected: "+old.code);
  assert.ok(!valid({...old,message:old.code,v:2}),"unknown projection version accepted");
}
assert.deepEqual([projected[0].code,projected[0].illegal_5xx,projected[0].scanAttempted],
  ["MX_SESSION",undefined,undefined],"pre-body DATA refusal must remain a sampled session, not a message alarm");
assert.equal(projected[2].illegal_5xx,9,"maximum of exact counters across all nine buckets");
for (const i of [1,3]) {
  assert.equal(projected[i].spamNotScanned,true,"count bounded rspamd cause or verdict once per message");
  assert.equal(projected[i].scanAttempted,true,"skipped message belongs in denominator");
}
const filtered = projected[wire.length];
assert.deepEqual(filtered.minutes[0].replies,{},"projector exported an unregistered reply tuple");
assert.deepEqual(filtered.minutes[0].sessions_without_body,{conn_ip:2},"projector exported an unregistered refusal reason");
assert.deepEqual(filtered.minutes[0].sampled_out,{});
assert.equal(filtered.illegal_5xx,12);
assert.ok(valid(filtered));
assert.deepEqual(projected.slice(wire.length+1,wire.length+4),[null,null,null],"malformed versioned records must not poison a batch");
const skips = projected.slice(wire.length+4,wire.length+4+scannerEvents.length);
for (const event of invalidSessions) {
  assert.ok(!valid({...event,message:event.code}),"intake accepted an invalid refusal set");
}
assert.ok(projected.slice(-invalidSessions.length).every((fact: unknown) => fact === null),
  "projector accepted an invalid refusal set");
const refusalModel = sessionModel.properties!.refusals;
assert.equal(refusalModel.maxItems,reasons.length-1,"refusal set must be bounded by the registry");
assert.deepEqual((refusalModel.items as Schema).enum,reasons.filter(r => r !== "no_transaction"),
  "refusal set must use registered reasons, excluding the no-transaction counter");
assert.deepEqual(skips.map((f: {spamNotScanned?:boolean} | null) => f?.spamNotScanned),
  [...skipCauses.map(() => true),undefined,undefined,undefined],"only a terminal bounded rspamd cause counts");
assert.equal(skips.at(-2).mailScan,undefined,"unlabelled scanner diagnostics must not double count a skip");
assert.equal(skips.at(-1),null,"probe is never a mail scan");
for (const [field,badKey] of [["replies","rcpt/550:private_text:written"],["replies","private/550:ok:written"],
  ["sessions_without_body","private_text"],["sampled_out","private_text"]]) {
  const bad = {...host,message:host.code,minutes:[{...minutes[0],[field]:{[badKey]:1}}]};
  assert.ok(!valid(bad),"unknown histogram key accepted: "+field);
}
for (const bad of [invalidHost,unsafe,{...session,weight:-1},{...session,weight:1e30},{...session,weight:undefined},{...session,private:true},
  {...message,boot_id:"raw"}, {...host,minutes:[{...minutes[0],gap_minutes:-1}]},
  {...host,sampling:{first:60}}, {...host,in_flight:{...host.in_flight,other:1}},
  {...message,verdicts:{...verdicts,spf:"arbitrary"}}, {...message,weight:1}]) {
  assert.ok(!valid(JSON.parse(JSON.stringify({...bad,message:bad.code}))),"intake accepted malformed "+bad.code);
}
const lossCheck = `import json,sys
from facts import project
loss = {}
for event in json.load(sys.stdin):
    assert project(event, loss) is None
print(json.dumps(loss))`;
const {v: omitted, ...missingVersion} = session;
assert.deepEqual(JSON.parse(execFileSync("python3",["-B","-c",lossCheck],{cwd:new URL("host/",here),
  input:JSON.stringify([missingVersion,{...session,stage:"new_stage"},{...message,v:2},{...host,log:{}}]),encoding:"utf8"})),
  {MX_SESSION:2,MX_MESSAGE:1,MX_HOST:1},"malformed wire records must count only their bounded type");
// Both try counters are u32 on the producer. Check the projection and direct intake
// separately; the overlap model keeps nullable counters, but has the same upper bound.
const atLimit = {...message,store_tries:2**32-1,commit_tries:2**32-1,commit_state:"recorded"};
const refused = {...message,commit_state:"refused",commit_tries:0};
const overflow = ["store_tries","commit_tries"].flatMap(field => [2**32,2**53].map(n => ({...refused,[field]:n})));
for (const record of overflow) {
  assert.ok(!valid({...record,message:record.code}),"versioned intake must reject attempts above u32");
  assert.ok(!valid({code:record.code,message:record.code,v:1,commit_state:"refused",
    store_tries:record.store_tries,commit_tries:record.commit_tries}),"old projection must also bound attempts");
}
const attemptFacts = JSON.parse(execFileSync("python3",["-B","-c",project],{cwd:new URL("host/",here),
  input:JSON.stringify([atLimit,refused,...overflow,{code:"MX_MESSAGE",commit_state:"refused",commit_tries:2**32}]),encoding:"utf8"}));
assert.ok(valid(attemptFacts[0]) && attemptFacts[0].store_tries === 2**32-1 && attemptFacts[0].commit_tries === 2**32-1 && !attemptFacts[0].commitFailed,"preserve maximum u32 attempts");
assert.ok(valid(attemptFacts[1]) && attemptFacts[1].commitFailed,"refused state must signal commit failure independently of attempts");
assert.ok(attemptFacts.slice(2,-1).every((f:unknown) => f === null),"wire projection must reject attempts above u32");
assert.ok(!Object.hasOwn(attemptFacts.at(-1),"commit_tries") && attemptFacts.at(-1).commitFailed,"legacy projection must omit out-of-range attempts and signal the refusal");
const assembled = JSON.parse(execFileSync("python3",["-B","verify_host.py","--split-heartbeat"],{cwd:here,
  input:JSON.stringify(largeHost),encoding:"utf8"}));
assert.deepEqual(assembled.minutes,largeHost.minutes,"split heartbeat lost a minute or reply count");
assert.ok(valid(assembled),"intake rejected reassembled heartbeat");
// A scalar from a failed recording is evidence, even when no mail arrived. Exercise both
// host formats, including states older hosts never emitted and the entire readiness reason list.
const probeFailures = [
  "store_exists","store_denied","store_throttled","store_refused","store_server_error","store_transport","store_timeout","store_unknown",
  "object_mismatch","object_unavailable","region_unavailable","db_write_failed","probe_key","probe_late","probe_cut_off",
  "probe_timeout","probe_transport","probe_denied","probe_throttled","probe_bad_request","probe_bad_response","probe_server_error",
];
const down = ["lookup","commit","store","scanner","no_evidence","draining"];
const failures = probeFailures.flatMap(probe_state => [
  {...host,probe_state,probe_ms:23,probe_age_s:2,reasons:down},
  {code:"MX_HOST",ready:false,probe_state,probe_ms:23,probe_age_s:2,reasons:down},
]);
if (process.argv.includes("--heartbeat-stdin")) {
  const emitted = JSON.parse(readFileSync(0,"utf8"));
  assert.equal(emitted.code,"MX_HOST");
  assert.equal(emitted.probe_state,"probe_server_error");
  assert.deepEqual(emitted.reasons,["commit","no_evidence","drain_probes"]);
  assert.deepEqual([emitted.probe_ms,emitted.config_version,emitted.config_age_s,emitted.config_ms,emitted.config_reason,emitted.config_stale],
    [23,37,45,123,"config_timeout",true]);
  assert.deepEqual(emitted.levers,{drain:false,networks:2,domains:1});
  failures.push(emitted);
}
const transition = {code:"MX_DEPENDENCY",dependency:"Commit",working:false,reason:"probe_failed",
  probe_state:"probe_server_error",probe_ms:23,store_ms:7,record_ms:16};
const samples = [...failures,transition];
const received = JSON.parse(execFileSync("python3",["-B","-c",project],{cwd:new URL("host/",here),
  input:JSON.stringify(samples),encoding:"utf8"}));
for (const [i,row] of samples.entries()) {
  const fact = received[i];
  assert.ok(fact,"shipper dropped "+row.probe_state);
  assert.deepEqual(Object.fromEntries(Object.keys(row).map(key => [key,fact[key]])),row,"shipper changed a failed probe");
  assert.ok(valid(fact),"intake rejected "+row.probe_state);
}
assert.ok(!valid({...host,message:"MX_HOST",probe_state:"private_text"}),"unregistered probe state accepted");
console.log(`MX record shapes: ${Object.keys(paths).length} wire paths agree; ${reasons.length} registered reasons; session refusal sets and all nine minute buckets round-trip.`);
console.log(`MX_MESSAGE causes preserved and accepted, versioned and legacy: ${authCauses.join(", ")}.`);
