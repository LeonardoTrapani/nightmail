// Roll back one explicit, immutable Worker version. Compare with the reviewed branch, never the candidate's idea of the floor.
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const [stage,id,...extra]=process.argv.slice(2);
if (!['dev','production'].includes(stage) || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id) || extra.length)
  throw Error('Usage: node api/scripts/rollback-worker.mjs dev|production <Worker version UUID>');
const cwd=fileURLToPath(new URL('../',import.meta.url));
const read=(cmd,args)=>execFileSync(cmd,args,{cwd,encoding:'utf8'}).trim();
const git=(...args)=>read('git',args);
const wrangler=fileURLToPath(new URL('../node_modules/.bin/wrangler',import.meta.url));
const config=['--config',stage==='dev'?'wrangler.dev.jsonc':'wrangler.prod.jsonc'];
const ref='refs/heads/'+stage;
const [tip,matched]=git('ls-remote','--exit-code','--refs','origin',ref).split('\t');
if (matched!==ref || !/^[0-9a-f]{40}$/.test(tip)) throw Error('Cannot resolve reviewed stage release');
git('fetch','--no-tags','origin',tip);
if (git('rev-parse','--is-shallow-repository')!=='false') throw Error('The rollback floor needs full release history');
const version=JSON.parse(read(wrangler,['versions','view',id,'--json',...config]));
const stamps=version.resources?.bindings?.filter(b=>b.name==='DEPLOY_SHA' && b.type==='plain_text');
const candidate=stamps?.[0]?.text;
if (version.id!==id || stamps?.length!==1 || !/^[a-f0-9]{40}$/.test(candidate)) throw Error('Cannot establish source of Worker version');
git('merge-base','--is-ancestor',candidate,tip);
const path='api/mx-key-floor.json', floorAt=sha=>JSON.parse(git('show',sha+':'+path))[stage];
const floor=floorAt(tip);
if (!Number.isSafeInteger(floor) || floor<0) throw Error('Invalid stage rollback floor');
if (floor>0) {
  // Consider every first-parent change to the file, including merges. Both stages share it.
  let boundary;
  for (const sha of git('rev-list','--first-parent',tip,'--',':(top)'+path).split('\n')) {
    if (floorAt(sha)!==floor) break;
    boundary=sha;
  }
  if (!boundary || floorAt(candidate)!==floor) throw Error('Worker version is below the MX key floor');
  git('merge-base','--is-ancestor',boundary,candidate);
}
execFileSync(wrangler,['rollback',id,...config],{cwd,stdio:'inherit'});
