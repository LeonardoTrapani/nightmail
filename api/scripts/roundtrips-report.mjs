// node --import tsx scripts/roundtrips-report.mjs inventory
// node scripts/roundtrips-report.mjs csv trace1.ndjson ...   (one row per actual request)
// node scripts/roundtrips-report.mjs check baseline.ndjson candidate.ndjson   (named scenarios only)
// node scripts/roundtrips-report.mjs summary [--budget budget.json] trace1.ndjson ...   (per METHOD /route, incl. http)
// node scripts/roundtrips-report.mjs check-budget budget.json trace1.ndjson ...
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
const verbs = new Set(['GET','POST','DELETE','PATCH','PUT','HEAD']);
const TX_LABELS = { begin: 'BEGIN', start: 'BEGIN', commit: 'COMMIT', rollback: 'ROLLBACK', 'rollback-to': 'ROLLBACK TO', savepoint: 'SAVEPOINT', release: 'RELEASE' };
const template = path => path.replace(/:([A-Za-z]\w*)/g, '{$1}');
const quote = v => '"'+String(v ?? '').replaceAll('"','""')+'"';
const load = path => readFileSync(path,'utf8').trim().split('\n').filter(Boolean).map(s=>JSON.parse(s));
const flightTx = f => f.tx ?? (f.sql?.length === 1 ? TX_LABELS[String(f.sql[0]).split(' ', 1)[0].toLowerCase()] : null)
  ?? (f.commands?.length === 1 ? TX_LABELS[String(f.commands[0]).toLowerCase()] : null) ?? null;

export function phaseTrace(events) {
  const phases = [];
  let dbWaves = new Set(), dataWaves = new Set(), extRun = 0, extCalls = 0, maxConsecutiveDb = 0, maxConsecutiveDataDb = 0;
  const flushDb = () => {
    if (!dbWaves.size) return;
    phases.push(`DB(${dbWaves.size})`);
    if (dbWaves.size > maxConsecutiveDb) maxConsecutiveDb = dbWaves.size;
    if (dataWaves.size > maxConsecutiveDataDb) maxConsecutiveDataDb = dataWaves.size;
    dbWaves = new Set(); dataWaves = new Set();
  };
  const flushExt = () => {
    if (!extRun) return;
    phases.push(extRun === 1 ? 'EXT' : `EXT(${extRun})`);
    extRun = 0;
  };
  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    if (ev.kind === 'ext') { flushDb(); extRun++; extCalls++; }
    else { flushExt(); const w = ev.wave ?? (i + 1); dbWaves.add(w); if (!ev.tx) dataWaves.add(w); }
  }
  flushDb(); flushExt();
  return { phases, trace: phases.join(' -> '), maxConsecutiveDb, maxConsecutiveDataDb, extCalls };
}

export function counts(r) {
  const txs=[], open=new Map(), labels=[], txLabels=[];
  let statements=0, savepoints=0, txRoundTrips=0;
  for(const f of r.flights) {
    if(!f.done) throw Error('Unfinished pg exchange: '+r.method+' '+r.route+' '+r.requestId);
    const tx = flightTx(f);
    if (tx) { txRoundTrips++; txLabels.push(tx); }
    for(const [i,cmd] of f.commands.entries()) {
      const stmt = f.sql?.[i] ?? cmd;
      labels.push(stmt); statements++;
      if(cmd==='BEGIN' || cmd==='START') { const tx={n:0}; txs.push(tx); open.set(f.wire,tx); }
      if(open.has(f.wire)) open.get(f.wire).n++;
      if(cmd==='SAVEPOINT') savepoints++;
      if(cmd==='COMMIT' || cmd==='ROLLBACK' && !stmt.startsWith('rollback-to ')) open.delete(f.wire);
    }
  }
  const events = Array.isArray(r.events) ? r.events : r.flights.map(f => {
    const tx = flightTx(f);
    return { kind: 'db', wave: f.wave, ...(tx ? { tx } : {}) };
  });
  return { statements, exchanges:r.flights.length, sequential:r.depth, transactions:txs.length, sizes:txs.map(t=>t.n),
    savepoints, alreadyInTransaction:['T','E'].includes(r.flights[0]?.txBefore), labels, txRoundTrips, txLabels, ...phaseTrace(events) };
}

export function summarizeRoutes(rows, opts = {}) {
  const allowed = opts.sources ? new Set(opts.sources) : new Set(['http', 'scenario', 'fixture']);
  const byRoute = new Map();
  for (const r of rows) {
    if (r.nested) continue;
    if (r.source && !allowed.has(r.source)) continue;
    const key = `${r.method} ${template(r.route)}`;
    const c = counts(r), isErr = r.status >= 400;
    let entry = byRoute.get(key);
    if (!entry) {
      entry = { route: key, count: 0, errors: 0, maxConsecutiveDb: 0, maxConsecutiveDataDb: 0, maxExchanges: 0, maxSequential: 0,
        maxTxRoundTrips: 0, maxErrorConsecutiveDb: 0, worstTrace: '', worstErrorTrace: '', sources: new Set() };
      byRoute.set(key, entry);
    }
    entry.count++;
    if (r.source) entry.sources.add(r.source);
    if (isErr) {
      entry.errors++;
      if (c.maxConsecutiveDb > entry.maxErrorConsecutiveDb || (c.maxConsecutiveDb === entry.maxErrorConsecutiveDb && !entry.worstErrorTrace)) {
        entry.maxErrorConsecutiveDb = c.maxConsecutiveDb; entry.worstErrorTrace = c.trace;
      }
      continue;
    }
    if (c.maxConsecutiveDb > entry.maxConsecutiveDb || (c.maxConsecutiveDb === entry.maxConsecutiveDb && c.exchanges > entry.maxExchanges)) {
      entry.worstTrace = c.trace;
    }
    entry.maxConsecutiveDb = Math.max(entry.maxConsecutiveDb, c.maxConsecutiveDb);
    entry.maxConsecutiveDataDb = Math.max(entry.maxConsecutiveDataDb, c.maxConsecutiveDataDb);
    entry.maxExchanges = Math.max(entry.maxExchanges, c.exchanges);
    entry.maxSequential = Math.max(entry.maxSequential, c.sequential);
    entry.maxTxRoundTrips = Math.max(entry.maxTxRoundTrips, c.txRoundTrips);
  }
  return [...byRoute.values()].map(e => ({ ...e, sources: [...e.sources].sort() })).sort((a, b) => a.route.localeCompare(b.route));
}

export function checkRouteBudget(rows, budget = {}) {
  const summary = summarizeRoutes(rows);
  const def = budget.defaults?.maxConsecutiveDb ?? 1;
  const overrides = budget.runtime ?? budget.routes ?? {};
  const violations = [], tighten = [];
  for (const s of summary) {
    if (s.count === s.errors) continue;
    const cap = overrides[s.route]?.maxConsecutiveDb ?? def;
    if (s.maxConsecutiveDb > cap) violations.push({ route: s.route, maxConsecutiveDb: s.maxConsecutiveDb, cap, trace: s.worstTrace });
    else if (overrides[s.route]?.maxConsecutiveDb !== undefined && Math.max(s.maxConsecutiveDb, def) < cap) {
      tighten.push({ route: s.route, was: cap, now: s.maxConsecutiveDb });
    }
  }
  return { summary, violations, tighten };
}

export function checkBudgets(baseline, candidate) {
  const key=r=>[r.method,template(r.route),r.auth,r.credential,r.hosted,r.sample].join(' ');
  const cases=rows=>{
    const out=new Map();
    for(const r of rows) if(r.sample && (r.source==='scenario' || r.source==='http') && !r.nested && r.status>=200 && (r.status<300 || r.status===303)) {
      const k=key(r); if(out.has(k)) throw Error('Scenario is not unique: '+k); out.set(k,counts(r));
    }
    return out;
  };
  const a=cases(baseline), b=cases(candidate), errors=[];
  if(!a.size) throw Error('No measured scenario budgets');
  for(const [k,was] of a) {
    const now=b.get(k);
    if(!now){errors.push(k+': missing successful authenticated sample');continue;}
    if(now.sequential<=was.sequential && now.exchanges<=was.exchanges) continue;
    const bag=new Map();for(const label of was.labels) bag.set(label,(bag.get(label)??0)+1);
    const extra=now.labels.filter(l=>{const n=bag.get(l)??0; if(n>0){bag.set(l,n-1);return false;} return true;});
    errors.push(k+': sequential '+was.sequential+' → '+now.sequential+', exchanges '+was.exchanges+' → '+now.exchanges+'; '+(extra.length?'additional SQL: '+extra.join(' | '):'same SQL labels; dispatch became more serial'));
  }
  for(const k of b.keys()) if(!a.has(k)) errors.push(k+': uncovered scenario; review and record its budget');
  if(errors.length) throw Error(errors.join('\n'));
  return a.size;
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 const [action,...rest]=process.argv.slice(2);
 if(action==='inventory') {
   const {createOpenApiApp}=await import('../src/app.js'), app=await createOpenApiApp();
   const {createRegisteredDocument}=await import('../src/docs/openapi-docs.js');
   const open=createRegisteredDocument(app), rows=new Map();
   for(const [route,pathItem] of Object.entries(open.paths)) for(const [v,o] of Object.entries(pathItem)) {
     const method=v.toUpperCase(); if(!verbs.has(method) || !o.operationId) continue;
     rows.set(method+' '+route,{method,route,operation:o.operationId,group:o.tags[0],permission:o['x-nightmail-permission'],surface:'openapi'});
   }
   for(const r of app.routes) {
     if(!verbs.has(r.method) || r.path.endsWith('*')) continue;
     const route=template(r.path), k=r.method+' '+route;
     if(!rows.has(k)) rows.set(k,{method:r.method,route,surface:/^\/v1\/(?:support(?:[-/]|$)|operator\/(?:support|inbox)(?:[-/]|$)|operator\/(?:users|workspaces)\/\{id\}\/audit$|contact-support$|activity$|public\/support-keys$)/.test(route)?'support':'ancillary'});
   }
   rows.set('POST /mcp',{method:'POST',route:'/mcp',surface:'mcp'});
   console.log(JSON.stringify([...rows.values()],null,2));
 } else if(action==='csv' && rest.length) {
   const columns=['method','route','sample','auth','credential','hosted','source','nested','status','statements','exchanges','sequential','transactions','sizes','savepoints','alreadyInTransaction','labels','requestId','maxConsecutiveDb','txRoundTrips','extCalls','trace'];
   console.log(columns.join(','));
   for(const file of rest) for(const r of load(file)) {
     const c=counts(r), row={...r,...c,route:template(r.route),sizes:c.sizes.join('|'),labels:c.labels.join(' | ')};
     console.log(columns.map(k=>quote(row[k])).join(','));
   }
 } else if(action==='check' && rest.length===2) console.log('Within budget: '+checkBudgets(load(rest[0]),load(rest[1]))+' scenarios');
 else if((action==='summary' || action==='report' || action==='check-budget') && rest.length) {
   let budgetFile = null;
   const files = [];
   if (action === 'check-budget') { budgetFile = rest[0]; files.push(...rest.slice(1)); }
   else for (let i = 0; i < rest.length; i++) {
     if (rest[i] === '--budget' && rest[i + 1]) budgetFile = rest[++i];
     else files.push(rest[i]);
   }
   if (!files.length) throw Error('Pass at least one trace NDJSON file');
   const rows = files.flatMap(load), budget = budgetFile ? JSON.parse(readFileSync(budgetFile, 'utf8')) : {};
   const { summary, violations, tighten } = checkRouteBudget(rows, budget);
   const violated = new Set(violations.map(v => v.route));
   for (const s of summary) {
     const flag = violated.has(s.route) ? '[!]' : '   ';
     const err = s.errors ? ` errors=${s.errors}${s.worstErrorTrace ? ` (${s.worstErrorTrace})` : ''}` : '';
     console.log(`${flag} ${s.route}  maxConsecutiveDb=${s.maxConsecutiveDb}  exchanges=${s.maxExchanges}  tx=${s.maxTxRoundTrips}  n=${s.count}${err}  trace=${s.worstTrace || '-'}`);
   }
   for (const t of tighten) console.log(`WARN: [tighten] ${t.route} maxConsecutiveDb dropped ${t.was} -> ${t.now}`);
   if (violations.length) {
     const emit = budgetFile ? console.error : console.log, tag = budgetFile ? 'FAIL' : 'FLAG';
     for (const v of violations) emit(`${tag}: ${v.route} maxConsecutiveDb=${v.maxConsecutiveDb} > budget ${v.cap} (${v.trace})`);
     if (budgetFile) process.exitCode = 1;
   }
 } else throw Error('Use inventory, csv TRACE..., check BASELINE CANDIDATE, summary [--budget FILE] TRACE... or check-budget FILE TRACE...');
}
