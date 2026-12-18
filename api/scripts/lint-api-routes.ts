// Static AST route complexity, scalability and timeout linter (zero extra deps; uses installed TypeScript).
//   node --import tsx scripts/lint-api-routes.ts [--update | --ratchet] [--dir <path>] [--budget <path>] [target...]
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';

export type RuleId = 'no-db-in-loop' | 'no-ext-in-loop' | 'fetch-timeout' | 'no-unbounded-parallel' | 'no-async-foreach' | 'no-runtime-db-in-tx';
export interface RouteBudget { stmts?: number; cc?: number; db?: number; }
export interface BudgetFile {
  version: 1;
  defaults: { maxStmts: number; maxCc: number; maxInlineDb: number; maxConsecutiveDb: number };
  routes: Record<string, RouteBudget>;
  rules: Record<RuleId, Record<string, number>>;
  runtime?: Record<string, { maxConsecutiveDb: number; reason?: string }>;
}
export interface RouteMetrics { key: string; file: string; line: number; stmts: number; cc: number; db: number; }
export interface Finding { rule: RuleId; file: string; line: number; scope: string; detail: string; }
export interface LintResult {
  files: number; routes: RouteMetrics[]; findings: Finding[];
  failures: Array<{ check: string; file?: string; line?: number; message: string }>;
  warnings: Array<{ file?: string; message: string }>;
  baselined: number; ms: number; nextBudget: BudgetFile;
}

const DEFAULTS: BudgetFile['defaults'] = { maxStmts: 80, maxCc: 35, maxInlineDb: 4, maxConsecutiveDb: 1 };
const RULES: readonly RuleId[] = ['no-db-in-loop', 'no-ext-in-loop', 'fetch-timeout', 'no-unbounded-parallel', 'no-async-foreach', 'no-runtime-db-in-tx'];
const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete']);
const DB_METHODS = new Set(['execute', 'select', 'insert', 'update', 'delete', 'query', 'transaction']);
const DB_RECEIVERS = /^(?:db|tx|trx|executor|exec|pool|client|pg|conn|connection|database)$/i;
// no-runtime-db-in-tx: a Worker request's pool has one connection (Pool({ max: 1 })), so the outer pool used while a
// transaction holds it waits for itself (10-20 s, then a connect timeout). Node and the tests use max: 10 and never see it.
const RUNTIME_DB_METHODS = new Set(['execute', 'select', 'insert', 'update', 'delete', 'transaction']);
const RUNTIME_POOL_OWNERS = /^(?:runtime|rt|c\.env|call\.runtime)$/;
// Callbacks that run after the transaction commits, on a connection of their own.
const DETACHED_CALLS = new Set(['deferNudge', 'detach', 'afterwards']);
const STORAGE_METHODS = new Set(['get', 'put', 'head', 'delete', 'list']);
const STORAGE_RECEIVERS = /^(?:storage|bucket|r2|s3|objects|mailObjects|objectStore)$/i;
const SKIP_SEND_RECEIVERS = /^(?:ws|socket|webSocket|port|server|channel|res|reply|response)$/i;
const BRANCH_OPS = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken,
]);

const API_DIR = resolve(fileURLToPath(new URL('../', import.meta.url)));
const REPO_DIR = resolve(API_DIR, '..');
export const DEFAULT_SRC_DIR = resolve(API_DIR, 'src');
export const DEFAULT_BUDGET_PATH = resolve(API_DIR, 'scripts/api-route-budget.json');

const unwrap = (node: ts.Expression): ts.Expression => {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isTypeAssertionExpression(node) || ts.isSatisfiesExpression(node)) node = node.expression;
  return node;
};
const isFn = (n: ts.Node | undefined): n is ts.ArrowFunction | ts.FunctionExpression => !!n && (ts.isArrowFunction(n) || ts.isFunctionExpression(n));
const isAsync = (n: ts.FunctionLikeDeclaration) => !!n.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword);
const isLoop = (n: ts.Node) => ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n) || ts.isWhileStatement(n) || ts.isDoStatement(n);
const tailIdent = (expr: ts.Expression): string | null => {
  const e = unwrap(expr);
  return ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null;
};
const sortObj = <T>(rec: Record<string, T>): Record<string, T> =>
  Object.fromEntries(Object.keys(rec).sort().map(k => [k, rec[k]!]));
const emptyRules = (): BudgetFile['rules'] =>
  ({ 'no-db-in-loop': {}, 'no-ext-in-loop': {}, 'fetch-timeout': {}, 'no-unbounded-parallel': {}, 'no-async-foreach': {}, 'no-runtime-db-in-tx': {} });

function collectFiles(targets: string[], out: string[] = []): string[] {
  for (const target of targets) {
    const st = statSync(target);
    if (st.isFile()) { if (/\.(?:ts|mjs)$/.test(target)) out.push(target); continue; }
    for (const entry of readdirSync(target, { withFileTypes: true })) {
      if (entry.isDirectory()) { if (entry.name !== 'vendor' && entry.name !== 'node_modules') collectFiles([resolve(target, entry.name)], out); }
      else if (/\.(?:ts|mjs)$/.test(entry.name)) out.push(resolve(target, entry.name));
    }
  }
  return out;
}

function isDbCall(call: ts.CallExpression): boolean {
  const callee = unwrap(call.expression);
  if (ts.isIdentifier(callee)) return callee.text === 'deprecatedCallDb';
  if (!ts.isPropertyAccessExpression(callee) || !DB_METHODS.has(callee.name.text)) return false;
  const recv = tailIdent(callee.expression);
  return !!recv && DB_RECEIVERS.test(recv);
}

function isExtCall(call: ts.CallExpression, shadowed: Set<string>): boolean {
  const callee = unwrap(call.expression);
  if (ts.isIdentifier(callee)) return callee.text === 'fetch' && !shadowed.has('fetch');
  if (!ts.isPropertyAccessExpression(callee)) return false;
  const method = callee.name.text, recv = tailIdent(callee.expression);
  if (method === 'webhookFetch' || method === 'fetch' || method === 'renderHtmlImage') return true;
  if (method === 'send') return !!recv && !SKIP_SEND_RECEIVERS.test(recv) && !DB_RECEIVERS.test(recv);
  return STORAGE_METHODS.has(method) && !!recv && STORAGE_RECEIVERS.test(recv);
}

function awaitedIoKind(expr: ts.Expression, shadowed: Set<string>): 'db' | 'ext' | null {
  let cur: ts.Expression | undefined = expr;
  while (cur) {
    cur = unwrap(cur);
    if (ts.isCallExpression(cur)) {
      if (isDbCall(cur)) return 'db';
      if (isExtCall(cur, shadowed)) return 'ext';
      cur = cur.expression;
    } else if (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur) || ts.isAwaitExpression(cur)) {
      cur = cur.expression;
    } else break;
  }
  return null;
}

function containsIo(node: ts.Node, shadowed: Set<string>): boolean {
  let found = false;
  const walk = (n: ts.Node) => {
    if (found) return;
    if (ts.isCallExpression(n) && (isDbCall(n) || isExtCall(n, shadowed))) { found = true; return; }
    ts.forEachChild(n, walk);
  };
  walk(node);
  return found;
}

function measureHandler(fn: ts.ArrowFunction | ts.FunctionExpression): { stmts: number; cc: number; db: number } {
  let stmts = ts.isBlock(fn.body) ? 0 : 1, cc = 1, db = 0;
  const walk = (n: ts.Node) => {
    if (ts.isStatement(n) && !ts.isBlock(n) && !ts.isEmptyStatement(n)) stmts++;
    if (ts.isIfStatement(n) || isLoop(n) || ts.isCaseClause(n) || ts.isCatchClause(n) || ts.isConditionalExpression(n)) cc++;
    else if (ts.isBinaryExpression(n) && BRANCH_OPS.has(n.operatorToken.kind)) cc++;
    if (ts.isCallExpression(n) && isDbCall(n)) db++;
    ts.forEachChild(n, walk);
  };
  walk(fn.body);
  return { stmts, cc, db };
}

function resolveStr(expr: ts.Expression, consts: Map<string, string>, sf: ts.SourceFile): string {
  const e = unwrap(expr);
  if (ts.isStringLiteralLike(e)) return e.text;
  if (ts.isIdentifier(e)) return consts.get(e.text) ?? e.text;
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) return resolveStr(e.left, consts, sf) + resolveStr(e.right, consts, sf);
  if (ts.isTemplateExpression(e)) return e.head.text + e.templateSpans.map(s => '${' + resolveStr(s.expression, consts, sf) + '}' + s.literal.text).join('');
  return e.getText(sf).replace(/\s+/g, '');
}

function routeLabelFromConfig(arg: ts.Expression, consts: Map<string, string>, sf: ts.SourceFile): string {
  let e = unwrap(arg);
  if (ts.isCallExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === 'createRoute' && e.arguments[0]) e = unwrap(e.arguments[0]);
  if (!ts.isObjectLiteralExpression(e)) return e.getText(sf).replace(/\s+/g, '').slice(0, 64);
  let op: string | null = null, method: string | null = null, routePath: string | null = null, spreadOp: string | null = null;
  for (const prop of e.properties) {
    if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)) {
      if (prop.name.text === 'operationId') { const v = unwrap(prop.initializer); if (ts.isStringLiteralLike(v)) op = v.text; }
      else if (prop.name.text === 'method') method = resolveStr(prop.initializer, consts, sf).toUpperCase();
      else if (prop.name.text === 'path') routePath = resolveStr(prop.initializer, consts, sf);
    } else if (ts.isSpreadAssignment(prop) && !spreadOp) {
      const se = unwrap(prop.expression);
      if (ts.isCallExpression(se) && se.arguments[0] && ts.isStringLiteralLike(unwrap(se.arguments[0]))) spreadOp = (unwrap(se.arguments[0]) as ts.StringLiteralLike).text;
    }
  }
  return op ?? spreadOp ?? (method && routePath ? `${method} ${routePath}` : e.getText(sf).replace(/\s+/g, '').slice(0, 64));
}

function objHasSignal(obj: ts.ObjectLiteralExpression, signalVars: Set<string>): boolean {
  for (const p of obj.properties) {
    if ((ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && ts.isIdentifier(p.name) && p.name.text === 'signal') return true;
    if (ts.isSpreadAssignment(p)) { const se = unwrap(p.expression); if (ts.isIdentifier(se) && signalVars.has(se.text)) return true; }
  }
  return false;
}

function fetchHasSignal(call: ts.CallExpression, signalVars: Set<string>, reqVars: Set<string>): boolean {
  if (call.arguments.length === 1) { const a0 = unwrap(call.arguments[0]!); return ts.isIdentifier(a0) && reqVars.has(a0.text); }
  const a1 = call.arguments[1];
  if (!a1) return false;
  const init = unwrap(a1);
  if (ts.isObjectLiteralExpression(init)) return objHasSignal(init, signalVars);
  if (ts.isIdentifier(init)) return signalVars.has(init.text);
  return false;
}

function isBoundedSlice(expr: ts.Expression): boolean {
  const e = unwrap(expr);
  if (ts.isArrayLiteralExpression(e)) return true;
  if (ts.isIdentifier(e)) return /^(?:chunk|batch|slice|page|window)$/i.test(e.text);
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression) || e.expression.name.text !== 'slice' || e.arguments.length < 2) return false;
  const end = unwrap(e.arguments[1]!);
  if (ts.isNumericLiteral(end)) return Number(end.text) <= 50;
  if (ts.isIdentifier(end)) return /^[A-Z][A-Z0-9_]*$/.test(end.text);
  return ts.isBinaryExpression(end) && end.operatorToken.kind === ts.SyntaxKind.PlusToken;
}

function bindNames(name: ts.BindingName, out: Set<string>) {
  if (ts.isIdentifier(name)) out.add(name.text);
  else for (const el of name.elements) if (ts.isBindingElement(el)) bindNames(el.name, out);
}

/** `runtime.db.select(...)`, `c.env.db.execute(...)`: a query on the request's own pool rather than a transaction. */
function isRuntimePoolCall(call: ts.CallExpression, sf: ts.SourceFile): boolean {
  const callee = unwrap(call.expression);
  if (!ts.isPropertyAccessExpression(callee) || !RUNTIME_DB_METHODS.has(callee.name.text)) return false;
  const pool = unwrap(callee.expression);
  return ts.isPropertyAccessExpression(pool) && pool.name.text === 'db' && RUNTIME_POOL_OWNERS.test(unwrap(pool.expression).getText(sf).replace(/\s+/g, ''));
}

/** `DbExecutor`, `Pick<DbExecutor, …>` or `DbExecutor | undefined`, but not `(tx: DbExecutor) => …` (a callback's parameter). */
function typedDbExecutor(type: ts.TypeNode): boolean {
  if (ts.isFunctionTypeNode(type) || ts.isConstructorTypeNode(type)) return false;
  if (ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName) && type.typeName.text === 'DbExecutor') return true;
  return ts.forEachChild(type, c => ts.isTypeNode(c) ? typedDbExecutor(c) || undefined : undefined) ?? false;
}

/** `loadRuntimeOverrides(runtime)` without `{ db }` (or a spread that may carry it) reads through `runtime.db`. */
function loadsOverridesFromPool(call: ts.CallExpression): boolean {
  if (tailIdent(call.expression) !== 'loadRuntimeOverrides') return false;
  const options = call.arguments[1] && unwrap(call.arguments[1]);
  if (!options) return true;
  if (!ts.isObjectLiteralExpression(options)) return false;
  return !options.properties.some(p => ts.isSpreadAssignment(p) || (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && ts.isIdentifier(p.name) && p.name.text === 'db');
}

function scanFile(absPath: string, rel: string, routes: RouteMetrics[], findings: Finding[]) {
  const text = readFileSync(absPath, 'utf8');
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, absPath.endsWith('.mjs') ? ts.ScriptKind.JS : ts.ScriptKind.TS);
  const consts = new Map<string, string>(), seenKeys = new Map<string, number>();
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue;
    for (const d of st.declarationList.declarations) {
      if (ts.isIdentifier(d.name) && d.initializer && ts.isStringLiteralLike(unwrap(d.initializer))) consts.set(d.name.text, (unwrap(d.initializer) as ts.StringLiteralLike).text);
    }
  }
  const lineOf = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const hasIgnore = (n: ts.Node, tag: string) => {
    const start = Math.max(0, text.lastIndexOf('\n', n.getFullStart()) + 1);
    const end = text.indexOf('\n', n.getEnd());
    return text.slice(start, end < 0 ? text.length : end).includes(`route-lint: ${tag}`);
  };
  const shadowed = new Set<string>(), signalVars = new Set<string>(), reqVars = new Set<string>();
  const scopeStack = ['<top>'];
  // inTx: inside a .transaction(tx => ...) callback. inExecutor: inside a function given a DbExecutor, which may be a tx.
  const txCallbacks = new Set<ts.Node>(), detachedCallbacks = new Set<ts.Node>();
  // inOwnExecutor: inside a function whose own parameter is typed DbExecutor (a callback parameter typed
  // (tx: DbExecutor) => … does not count), where the caller may pass a transaction holding the only connection.
  let inTx = false, inExecutor = false, inOwnExecutor = false;
  // A parameter typed DbExecutor, or with a type declared in this file that carries one (SendCall's db).
  const executorTypes = ['DbExecutor'];
  for (const st of sf.statements) if ((ts.isTypeAliasDeclaration(st) || ts.isInterfaceDeclaration(st)) && /\bDbExecutor\b/.test(st.getText(sf))) executorTypes.push(st.name.text);
  const executorType = new RegExp(`\\b(?:${executorTypes.join('|')})\\b`);

  function withBindings(adds: string[], sigs: string[], reqs: string[], run: () => void) {
    const prevS = adds.filter(k => !shadowed.has(k)), prevG = sigs.filter(k => !signalVars.has(k)), prevR = reqs.filter(k => !reqVars.has(k));
    prevS.forEach(k => shadowed.add(k)); prevG.forEach(k => signalVars.add(k)); prevR.forEach(k => reqVars.add(k));
    try { run(); } finally { prevS.forEach(k => shadowed.delete(k)); prevG.forEach(k => signalVars.delete(k)); prevR.forEach(k => reqVars.delete(k)); }
  }

  function visit(n: ts.Node, loopDepth: number, nextScope?: string) {
    const pushed = !!nextScope;
    if (nextScope) scopeStack.push(nextScope);
    try {
      if (ts.isImportDeclaration(n) && n.importClause) {
        const ic = n.importClause;
        if (ic.name) shadowed.add(ic.name.text);
        if (ic.namedBindings) {
          if (ts.isNamespaceImport(ic.namedBindings)) shadowed.add(ic.namedBindings.name.text);
          else for (const el of ic.namedBindings.elements) shadowed.add(el.name.text);
        }
      }
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
        const name = n.name.text;
        if (name === 'fetch') shadowed.add('fetch');
        if (n.initializer) {
          const init = unwrap(n.initializer);
          if (ts.isObjectLiteralExpression(init) && objHasSignal(init, signalVars)) signalVars.add(name);
        }
      }
      if (ts.isFunctionLike(n) && !ts.isGetAccessorDeclaration(n) && !ts.isSetAccessorDeclaration(n)) {
        const adds: string[] = [], sigs: string[] = [], reqs: string[] = [];
        const fnName = ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n) || ts.isFunctionExpression(n)
          ? (n.name && ts.isIdentifier(n.name) ? n.name.text : undefined)
          : (ts.isVariableDeclaration(n.parent) && ts.isIdentifier(n.parent.name) ? n.parent.name.text : undefined);
        const parentIsTypeofFetch = ts.isVariableDeclaration(n.parent) && !!n.parent.type && /\btypeof\s+fetch\b/.test(n.parent.type.getText(sf));
        let ep: ts.Node | undefined = n.parent?.parent;
        while (ep && (ts.isSatisfiesExpression(ep) || ts.isAsExpression(ep) || ts.isParenthesizedExpression(ep))) ep = ep.parent;
        const isWorkerFetch = ts.isMethodDeclaration(n) && fnName === 'fetch' && ts.isObjectLiteralExpression(n.parent) && !!ep && ts.isExportAssignment(ep);
        for (const [idx, p] of n.parameters.entries()) {
          const names = new Set<string>(); bindNames(p.name, names);
          for (const k of names) if (k === 'fetch') adds.push('fetch');
          if (ts.isIdentifier(p.name)) {
            const pt = p.type?.getText(sf) ?? '';
            if (/\bRequestInit\b/.test(pt) || (parentIsTypeofFetch && idx === 1)) sigs.push(p.name.text);
            if (/^Request$/.test(pt.trim()) || (isWorkerFetch && idx === 0)) reqs.push(p.name.text);
          }
        }
        const label = nextScope ? undefined : fnName;
        if (label) scopeStack.push(label);
        const outerTx = inTx, outerExecutor = inExecutor, outerOwnExecutor = inOwnExecutor;
        if (detachedCallbacks.has(n)) inTx = inExecutor = inOwnExecutor = false;
        if (txCallbacks.has(n)) inTx = true;
        if (n.parameters.some(p => p.type && executorType.test(p.type.getText(sf)))) inExecutor = true;
        if (n.parameters.some(p => p.type && typedDbExecutor(p.type))) inOwnExecutor = true;
        try { withBindings(adds, sigs, reqs, () => ts.forEachChild(n, c => visit(c, 0))); }
        finally { inTx = outerTx; inExecutor = outerExecutor; inOwnExecutor = outerOwnExecutor; }
        if (label) scopeStack.pop();
        return;
      }
      if (isLoop(n)) {
        const bounded = hasIgnore(n, 'bounded-chunk');
        const nextDepth = bounded ? loopDepth : loopDepth + 1;
        ts.forEachChild(n, c => visit(c, nextDepth));
        return;
      }
      if (loopDepth > 0 && ts.isAwaitExpression(n) && !hasIgnore(n, 'bounded-chunk')) {
        const kind = awaitedIoKind(n.expression, shadowed);
        if (kind) findings.push({ rule: kind === 'db' ? 'no-db-in-loop' : 'no-ext-in-loop', file: rel, line: lineOf(n), scope: scopeStack.at(-1)!, detail: n.getText(sf).replace(/\s+/g, ' ').slice(0, 80) });
      }
      if (ts.isCallExpression(n)) {
        const callee = unwrap(n.expression);
        const method = tailIdent(callee);
        if (method === 'transaction' && ts.isPropertyAccessExpression(callee) && isFn(n.arguments[0]) && n.arguments[0].parameters[0] && ts.isIdentifier(n.arguments[0].parameters[0].name)) txCallbacks.add(n.arguments[0]);
        if (method && DETACHED_CALLS.has(method)) for (const a of n.arguments) if (isFn(unwrap(a))) detachedCallbacks.add(unwrap(a));
        if (inTx && isRuntimePoolCall(n, sf)) {
          findings.push({ rule: 'no-runtime-db-in-tx', file: rel, line: lineOf(n), scope: scopeStack.at(-1)!, detail: `${callee.getText(sf).replace(/\s+/g, '')}() on the request pool inside a transaction: use tx` });
        } else if (inOwnExecutor && isRuntimePoolCall(n, sf)) {
          findings.push({ rule: 'no-runtime-db-in-tx', file: rel, line: lineOf(n), scope: scopeStack.at(-1)!, detail: `${callee.getText(sf).replace(/\s+/g, '')}() on the request pool beside a DbExecutor parameter that may be a tx: use it, or deferNudge` });
        }
        if ((inTx || inExecutor) && loadsOverridesFromPool(n)) {
          findings.push({ rule: 'no-runtime-db-in-tx', file: rel, line: lineOf(n), scope: scopeStack.at(-1)!, detail: 'loadRuntimeOverrides() without { db } where a transaction may hold the pool' });
        }
        if (ts.isIdentifier(callee) && callee.text === 'fetch' && !shadowed.has('fetch') && !fetchHasSignal(n, signalVars, reqVars) && !hasIgnore(n, 'no-timeout')) {
          findings.push({ rule: 'fetch-timeout', file: rel, line: lineOf(n), scope: scopeStack.at(-1)!, detail: 'fetch() missing signal / AbortSignal.timeout' });
        }
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'forEach' && isFn(n.arguments[0]) && isAsync(n.arguments[0])) {
          findings.push({ rule: 'no-async-foreach', file: rel, line: lineOf(n), scope: scopeStack.at(-1)!, detail: 'forEach(async ...) discards returned promises' });
        }
        if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(unwrap(callee.expression)) && (unwrap(callee.expression) as ts.Identifier).text === 'Promise' &&
            (callee.name.text === 'all' || callee.name.text === 'allSettled') && n.arguments[0]) {
          const a0 = unwrap(n.arguments[0]);
          if (ts.isCallExpression(a0) && ts.isPropertyAccessExpression(a0.expression) && (a0.expression.name.text === 'map' || a0.expression.name.text === 'flatMap') &&
              isFn(a0.arguments[0]) && !isBoundedSlice(a0.expression.expression) && containsIo(a0.arguments[0].body, shadowed) && !hasIgnore(n, 'bounded-parallel')) {
            findings.push({ rule: 'no-unbounded-parallel', file: rel, line: lineOf(n), scope: scopeStack.at(-1)!, detail: `Promise.${callee.name.text}(...${a0.expression.name.text}()) calling DB/fetch without chunking` });
          }
        }
        let handler: ts.ArrowFunction | ts.FunctionExpression | null = null, routeLabel: string | null = null;
        if (ts.isPropertyAccessExpression(callee)) {
          const recv = tailIdent(callee.expression), m = callee.name.text, last = n.arguments.at(-1);
          if (recv && /^(?:app|router)$/i.test(recv) && isFn(last)) {
            if (m === 'openapi' && n.arguments.length >= 2) { handler = last; routeLabel = routeLabelFromConfig(n.arguments[0]!, consts, sf); }
            else if (HTTP_METHODS.has(m) && n.arguments.length >= 2) { handler = last; routeLabel = `${m.toUpperCase()} ${resolveStr(n.arguments[0]!, consts, sf)}`; }
            else if (m === 'on' && n.arguments.length >= 3 && last.parameters.length < 2) { handler = last; routeLabel = `${resolveStr(n.arguments[0]!, consts, sf).toUpperCase()} ${resolveStr(n.arguments[1]!, consts, sf)}`; }
          }
        } else if (ts.isIdentifier(callee) && callee.text === 'rule' && n.arguments.length >= 3 && tailIdent(n.arguments[0]!) === 'app' && isFn(n.arguments[2])) {
          handler = n.arguments[2]; routeLabel = routeLabelFromConfig(n.arguments[1]!, consts, sf);
        }
        if (handler && routeLabel) {
          const base = `${rel}:${routeLabel}`, idx = (seenKeys.get(base) ?? 0) + 1;
          seenKeys.set(base, idx);
          const key = idx === 1 ? base : `${base}#${idx}`;
          routes.push({ key, file: rel, line: lineOf(n), ...measureHandler(handler) });
          ts.forEachChild(n, c => visit(c, loopDepth, c === handler ? routeLabel : undefined));
          return;
        }
      }
      if (ts.isBlock(n)) {
        const snapS = new Set(shadowed), snapG = new Set(signalVars);
        try { ts.forEachChild(n, c => visit(c, loopDepth)); }
        finally {
          for (const k of [...shadowed]) if (!snapS.has(k)) shadowed.delete(k);
          for (const k of [...signalVars]) if (!snapG.has(k)) signalVars.delete(k);
        }
        return;
      }
      ts.forEachChild(n, c => visit(c, loopDepth));
    } finally { if (pushed) scopeStack.pop(); }
  }
  visit(sf, 0);
}

export function lintApiRoutes(opts: { targets?: string[]; budgetPath?: string | null; rootDir?: string } = {}): LintResult {
  const started = performance.now();
  const rootDir = opts.rootDir ?? REPO_DIR;
  const targets = opts.targets?.length ? opts.targets.map(t => resolve(t)) : [DEFAULT_SRC_DIR];
  const files = collectFiles(targets).sort();
  const routes: RouteMetrics[] = [], findings: Finding[] = [];
  for (const abs of files) {
    const rel = relative(rootDir, abs).replaceAll('\\', '/');
    scanFile(abs, rel.startsWith('..') ? abs : rel, routes, findings);
  }
  const hasBudget = opts.budgetPath !== null;
  const budgetPath = opts.budgetPath ?? DEFAULT_BUDGET_PATH;
  const existing: BudgetFile = hasBudget && existsSync(budgetPath)
    ? JSON.parse(readFileSync(budgetPath, 'utf8')) as BudgetFile
    : { version: 1, defaults: { ...DEFAULTS }, routes: {}, rules: emptyRules(), runtime: {} };
  const defaults = { ...DEFAULTS, ...existing.defaults };
  const failures: LintResult['failures'] = [], warnings: LintResult['warnings'] = [];
  let baselined = 0;

  const actualRoutes: Record<string, RouteBudget> = {};
  const routeMap = new Map(routes.map(r => [r.key, r]));
  for (const r of routes) {
    const over: RouteBudget = {};
    if (r.stmts > defaults.maxStmts) over.stmts = r.stmts;
    if (r.cc > defaults.maxCc) over.cc = r.cc;
    if (r.db > defaults.maxInlineDb) over.db = r.db;
    if (Object.keys(over).length) actualRoutes[r.key] = over;
    const allowed = existing.routes[r.key];
    if (allowed) baselined++;
    const checks: Array<['stmts' | 'cc' | 'db', number, number]> = [
      ['stmts', r.stmts, defaults.maxStmts], ['cc', r.cc, defaults.maxCc], ['db', r.db, defaults.maxInlineDb],
    ];
    for (const [field, val, def] of checks) {
      const cap = Math.max(allowed?.[field] ?? 0, def);
      if (val > cap) failures.push({ check: 'route-budget', file: r.file, line: r.line, message: `${r.key} ${field}=${val} exceeds budget ${cap} (default ${def})` });
      else if (allowed?.[field] !== undefined && Math.max(val, def) < allowed[field]!) {
        warnings.push({ file: r.file, message: `[tighten] ${r.key} ${field} dropped ${allowed[field]} -> ${val} (default ${def})` });
      }
    }
  }
  for (const [key, allowed] of Object.entries(existing.routes)) {
    if (!routeMap.has(key)) warnings.push({ message: `[tighten] remove obsolete route budget ${key}` });
    else if (!actualRoutes[key] && Object.keys(allowed).length && !warnings.some(w => w.message.includes(key + ' '))) {
      warnings.push({ message: `[tighten] ${key} is now within defaults` });
    }
  }

  const actualRules = emptyRules();
  const grouped = new Map<string, Finding[]>();
  for (const f of findings) {
    actualRules[f.rule][f.file] = (actualRules[f.rule][f.file] ?? 0) + 1;
    const k = `${f.rule}\0${f.file}`;
    const list = grouped.get(k);
    if (list) list.push(f); else grouped.set(k, [f]);
  }
  for (const rule of RULES) {
    const base = existing.rules?.[rule] ?? {}, cur = actualRules[rule];
    for (const [file, count] of Object.entries(cur).sort()) {
      const cap = base[file] ?? 0;
      if (cap > 0) baselined++;
      if (count > cap) {
        const hits = grouped.get(`${rule}\0${file}`)!;
        for (const h of hits) failures.push({ check: rule, file: h.file, line: h.line, message: `${rule} in ${h.file} (${count} > budget ${cap}, ${h.scope}): ${h.detail}` });
      } else if (count < cap) warnings.push({ file, message: `[tighten] ${rule} in ${file} dropped ${cap} -> ${count}` });
    }
    for (const [file, cap] of Object.entries(base).sort()) {
      if (!(file in cur) && cap > 0) warnings.push({ file, message: `[tighten] ${rule} in ${file} dropped ${cap} -> 0 (remove entry)` });
    }
  }

  const nextBudget: BudgetFile = {
    version: 1, defaults,
    routes: sortObj(actualRoutes),
    rules: Object.fromEntries(RULES.map(r => [r, sortObj(actualRules[r])])) as BudgetFile['rules'],
    runtime: existing.runtime ?? {},
  };
  return { files: files.length, routes, findings, failures, warnings, baselined, ms: performance.now() - started, nextBudget };
}

function ratchetBudget(prev: BudgetFile, next: BudgetFile): BudgetFile {
  const routes: Record<string, RouteBudget> = {};
  for (const [k, p] of Object.entries(prev.routes)) {
    const n = next.routes[k];
    if (!n) continue;
    const kept: RouteBudget = {};
    for (const f of ['stmts', 'cc', 'db'] as const) if (p[f] !== undefined && n[f] !== undefined) kept[f] = Math.min(p[f]!, n[f]!);
    if (Object.keys(kept).length) routes[k] = kept;
  }
  const rules = emptyRules();
  for (const r of RULES) {
    for (const [file, p] of Object.entries(prev.rules?.[r] ?? {})) {
      const n = next.rules[r][file];
      if (n !== undefined && n > 0) rules[r][file] = Math.min(p, n);
    }
  }
  return { version: 1, defaults: prev.defaults, routes: sortObj(routes), rules: Object.fromEntries(RULES.map(r => [r, sortObj(rules[r])])) as BudgetFile['rules'], runtime: prev.runtime ?? {} };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2).filter(a => a !== '--');
  let update = false, ratchet = false, noBudget = false, budgetArg: string | undefined;
  const targets: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--update') update = true;
    else if (a === '--ratchet') ratchet = true;
    else if (a === '--no-budget') noBudget = true;
    else if (a === '--dir' && args[i + 1]) targets.push(args[++i]!);
    else if (a === '--budget' && args[i + 1]) budgetArg = args[++i]!;
    else if (!a.startsWith('-')) targets.push(a);
    else throw Error(`Unknown option: ${a}`);
  }
  const budgetPath = noBudget || (targets.length && !budgetArg && !update && !ratchet) ? null : resolve(budgetArg ?? DEFAULT_BUDGET_PATH);
  const res = lintApiRoutes({ targets, budgetPath });
  if (update) {
    if (!budgetPath) throw Error('Pass --budget when using --update with custom targets');
    writeFileSync(budgetPath, JSON.stringify(res.nextBudget, null, 2) + '\n');
    console.log(`Updated ${relative(REPO_DIR, budgetPath)}: ${Object.keys(res.nextBudget.routes).length} routes over defaults, ${res.findings.length} rule hits (${res.routes.length} routes across ${res.files} files in ${(res.ms / 1000).toFixed(2)}s).`);
  } else {
    for (const w of res.warnings) console.log(`WARN: ${w.message}`);
    if (ratchet && budgetPath && existsSync(budgetPath)) {
      const prev = JSON.parse(readFileSync(budgetPath, 'utf8')) as BudgetFile;
      writeFileSync(budgetPath, JSON.stringify(ratchetBudget(prev, res.nextBudget), null, 2) + '\n');
      console.log(`Ratcheted ${relative(REPO_DIR, budgetPath)} (${res.warnings.length} tighten hint${res.warnings.length === 1 ? '' : 's'} applied).`);
    }
    for (const f of res.failures) console.error(`FAIL ${f.file ?? ''}${f.line ? ':' + f.line : ''}: ${f.message}`);
    console.log(`API routes: ${res.routes.length} routes across ${res.files} files checked in ${(res.ms / 1000).toFixed(2)}s (${res.failures.length} failure${res.failures.length === 1 ? '' : 's'}, ${res.warnings.length} tighten hint${res.warnings.length === 1 ? '' : 's'}, ${res.baselined} baselined).`);
    if (res.failures.length) {
      console.error('Fix the regression above, or run `cd api && bun run lint:routes -- --update` if intentionally baselining.');
      process.exitCode = 1;
    }
  }
}
