import type { Env } from '../env.js';
import { readCapped } from '../attachments.js';
import { CREDENTIAL_SHAPES, LINK_ORIGINS } from '../../../api/src/output-gate.js';
import { ToolFailure } from './tools.js';

// Strict GitHub Issues client for agent_feedback auto-triage.
// - Hard-pinned to https://api.github.com and repository anomalyco/nightmail.
// - Never follows redirects so GITHUB_ISSUES_TOKEN cannot be forwarded off api.github.com.
// - Every title and body written to public GitHub passes scrubForPublicGithub() first.

export const GITHUB_REPO = 'anomalyco/nightmail';
export const GITHUB_API = 'https://api.github.com';
export const GITHUB_ISSUE_URL = /^https:\/\/github\.com\/anomalyco\/nightmail\/issues\/(\d+)$/;
export const GITHUB_LABELS = ['agent-feedback', 'bug', 'docs', 'enhancement'] as const;
export type GithubLabel = (typeof GITHUB_LABELS)[number];

export const MAX_ISSUE_TITLE = 120;
export const MAX_ISSUE_BODY = 2_000;
const MAX_GITHUB_RESPONSE_BYTES = 512 * 1024;
const GITHUB_TIMEOUT_MS = 15_000;

const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;
const MARKDOWN_IMAGE = /!\[[^\]]*\]\([^)]*\)/g;
const URL_USERINFO = /([a-z][a-z0-9+.-]*:\/\/)[^\s/]+@/gi;
const EXTERNAL_URL = /\b(?:https?:\/\/|www\.)[^\s<>()"'\]]+/gi;
const TOKEN_PREFIX = /\b(?:nm|os|sk|pk|rk|ghp|gho|ghu|ghs|ghr|github_pat|whsec|fwd|bane)_[A-Za-z0-9_+/=-]{6,}|\bsk-[A-Za-z0-9_-]{12,}|\bxox[abprs]-[A-Za-z0-9-]{6,}|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g;
const AUTH_SCHEME = /\b(bearer|basic|dpop)(\s+)(?!\[redacted-)[A-Za-z0-9._~+/=-]{8,}/gi;
// Handles unquoted and JSON/YAML-quoted secret keys (e.g. password=foo, "password": "foo", 'api_key': 'bar').
const LABELLED_SECRET = /\b(api[_-]?key|apikey|x-api-key|client[_-]?secret|secret|password|passwd|pwd|authorization|access[_-]?token|refresh[_-]?token|token)(["']?\s*[:=]\s*)(["']?)(?!\[redacted-)(?!(?:bearer|basic|dpop)\s)[^\s"',;\]}>]{4,}/gi;
const EMAIL_ADDR = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const WORKSPACE_ID = /\bws_[A-Za-z0-9_-]{4,}\b/g;
const CUSTOMER_ID = /\b(?:usr|key|agt|mbk|apw|mbx|dom|wh|whd|sgr|sho|snt|conv|tkt|sac)_[A-Za-z0-9_-]{6,}\b|\bmcp_[A-Za-z0-9_-]{4,}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
// Full, compressed and IPv4-mapped IPv6 literals; requires at least two colons with either "::" or 4+ hex groups so HH:MM:SS timestamps are untouched.
const IPV6 = /(?<![A-Za-z0-9:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|:(?::[0-9a-f]{1,4}){1,7}|::ffff:(?:\d{1,3}\.){3}\d{1,3}|::)(?![A-Za-z0-9:])/gi;
const IPV4 = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\.?\d)/g;
const LONG_OPAQUE = /[A-Za-z0-9_+/=-]{32,}/g;
const REQ_ID = /^req_[0-9a-f]{32}$/;
const MENTION = /(?<![A-Za-z0-9._%+-])@([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\/[A-Za-z0-9._-]+)?)/g;

const looksOpaqueSecret = (s: string) =>
  !REQ_ID.test(s) && /[0-9]/.test(s) && ((/[a-z]/.test(s) && /[A-Z]/.test(s)) || /^[0-9a-f]{40,}$/i.test(s));

const isAllowedPublicUrl = (url: string) =>
  /^https:\/\//i.test(url) && LINK_ORIGINS.some(origin => url === origin || url.startsWith(`${origin}/`) || url.startsWith(`${origin}?`));

/**
 * Strips secrets, credentials, URL userinfo, Markdown images, third-party URLs, emails, IP addresses,
 * workspace/internal/UUID IDs, control characters, and live @mentions before any text reaches public GitHub.
 */
export function scrubForPublicGithub(raw: string, maxLength = MAX_ISSUE_BODY): string {
  let out = raw.normalize('NFC').replace(/\r\n?/g, '\n').replace(CONTROL, '');
  // Strip Markdown images first so GitHub Camo cannot be forced to fetch tracking pixels.
  out = out.replace(MARKDOWN_IMAGE, '[redacted-image]');
  // Strip scheme://user:pass@ before email/URL passes so credentials on non-TLD hosts or with '@' are removed whole.
  out = out.replace(URL_USERINFO, '$1[redacted-credentials]@');
  for (const pattern of CREDENTIAL_SHAPES) out = out.replace(pattern, '[redacted-token]');
  out = out.replace(TOKEN_PREFIX, '[redacted-token]');
  out = out.replace(AUTH_SCHEME, (_m, scheme: string, space: string) => `${scheme}${space}[redacted-token]`);
  out = out.replace(LABELLED_SECRET, (_m, label: string, sep: string, quote: string) => `${label}${sep}${quote}[redacted-token]`);
  // Redact external URLs outside Nightmail's own origins/repo to block phishing links in public issues.
  out = out.replace(EXTERNAL_URL, rawUrl => {
    const trimmed = rawUrl.replace(/[.,;:!?]+$/, '');
    const suffix = rawUrl.slice(trimmed.length);
    return isAllowedPublicUrl(trimmed) ? rawUrl : `[redacted-url]${suffix}`;
  });
  out = out.replace(EMAIL_ADDR, '[redacted-email]');
  out = out.replace(WORKSPACE_ID, '[redacted-workspace]');
  out = out.replace(CUSTOMER_ID, '[redacted-id]');
  out = out.replace(IPV6, match => match === '::' ? match : '[redacted-ip]');
  out = out.replace(IPV4, (match, a: string, b: string, c: string, d: string) =>
    [a, b, c, d].every(n => Number(n) <= 255) ? '[redacted-ip]' : match);
  out = out.replace(LONG_OPAQUE, token => looksOpaqueSecret(token) ? '[redacted-token]' : token);
  // Neutralize standalone GitHub @mentions without relying on backticks (immune to unclosed backticks or truncation).
  out = out.replace(MENTION, (_m, handle: string) => `(at)${handle}`);
  return out.replace(/\n{4,}/g, '\n\n\n').trim().slice(0, maxLength).trim();
}

const ALLOWED_PATH = /^\/(?:search\/issues|repos\/anomalyco\/nightmail\/issues(?:\/\d+(?:\/comments)?)?)$/;

async function githubRequest<T>(env: Env, method: 'GET' | 'POST', pathAndQuery: string, body?: unknown): Promise<{ status: number; data: T | null }> {
  const token = env.GITHUB_ISSUES_TOKEN?.trim();
  if (!token) throw new ToolFailure('GitHub triage is skipped because GITHUB_ISSUES_TOKEN is not configured.');
  const url = new URL(pathAndQuery, GITHUB_API);
  if (url.origin !== GITHUB_API || !ALLOWED_PATH.test(url.pathname)) {
    throw new ToolFailure('GitHub egress denied: path is outside anomalyco/nightmail issues.');
  }
  const headers: Record<string, string> = {
    authorization: `Bearer ${token}`,
    accept: 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28',
    'user-agent': 'nightmail-support',
  };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const init: RequestInit = {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'manual',
    signal: AbortSignal.timeout(GITHUB_TIMEOUT_MS),
  };
  const res = env.GITHUB_FAKE ? await env.GITHUB_FAKE.fetch(url.toString(), init) : await fetch(url.toString(), init);
  const length = Number(res.headers.get('content-length') ?? 0);
  const bytes = length > MAX_GITHUB_RESPONSE_BYTES ? (await res.body?.cancel(), null) : await readCapped(res.body, MAX_GITHUB_RESPONSE_BYTES);
  if (bytes === null) throw new ToolFailure('GitHub response was too large.');
  const text = new TextDecoder().decode(bytes);
  let data: T | null = null;
  try { data = text ? JSON.parse(text) as T : null; } catch { /* non-JSON */ }
  return { status: res.status, data };
}

export type GithubIssueSummary = {
  number: number;
  title: string;
  url: string;
  labels: string[];
  updatedAt: string;
  bodyPreview: string;
};

/** Strips all GitHub search qualifiers (including parenthesized/prefixed ones) and boolean operators so searches stay pinned to open issues in anomalyco/nightmail. */
export function sanitizeSearchQuery(raw: string): string {
  return raw
    .replace(CONTROL, ' ')
    .replace(/[+-]?[\w-]+:[^\s)]*/g, ' ')
    .replace(/[():"]/g, ' ')
    .replace(/\b(?:OR|AND|NOT)\b/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);
}

const EXPECTED_REPO_API = `${GITHUB_API}/repos/${GITHUB_REPO}`;

/** Read-only search of open issues on anomalyco/nightmail (up to 8 results). */
export async function searchGithubIssues(env: Env, rawQuery: string): Promise<{ query: string; items: GithubIssueSummary[] }> {
  const query = sanitizeSearchQuery(rawQuery);
  if (!query) throw new ToolFailure('Provide a few keywords to search open GitHub issues.');
  const q = `repo:${GITHUB_REPO} is:issue is:open ${query}`;
  type SearchItem = { number?: number; state?: string; title?: string; html_url?: string; repository_url?: string; labels?: { name?: string }[]; updated_at?: string; body?: string | null; pull_request?: unknown };
  const { status, data } = await githubRequest<{ items?: SearchItem[] }>(env, 'GET', `/search/issues?q=${encodeURIComponent(q)}&per_page=8`);
  if (status !== 200 || !data) throw new ToolFailure(`GitHub issue search failed (HTTP ${status}).`);
  const items: GithubIssueSummary[] = [];
  for (const item of data.items ?? []) {
    if (item.pull_request || typeof item.number !== 'number' || !Number.isSafeInteger(item.number) || item.number < 1) continue;
    const url = `https://github.com/${GITHUB_REPO}/issues/${item.number}`;
    // Defense in depth: ignore anything not verifiably an open issue in anomalyco/nightmail.
    if (item.state !== 'open' || item.html_url !== url) continue;
    if (item.repository_url !== undefined && item.repository_url !== EXPECTED_REPO_API) continue;
    items.push({
      number: item.number,
      title: String(item.title ?? '').slice(0, 200),
      url,
      labels: (item.labels ?? []).map(l => String(l?.name ?? '')).filter(Boolean).slice(0, 10),
      updatedAt: String(item.updated_at ?? '').slice(0, 40),
      bodyPreview: String(item.body ?? '').replace(/\s+/g, ' ').trim().slice(0, 400),
    });
  }
  return { query, items };
}

export type GithubWriteInput =
  | { action: 'create'; title: string; body: string; labels?: readonly string[] }
  | { action: 'comment'; issueNumber: number; body: string };

export type GithubWriteResult = { action: 'create' | 'comment'; number: number; url: string };

const ALLOWED_LABELS: ReadonlySet<string> = new Set(GITHUB_LABELS);

/** Creates a new issue or appends a comment to an existing open issue on anomalyco/nightmail, scrubbing title and body first. */
export async function writeGithubIssue(env: Env, input: GithubWriteInput): Promise<GithubWriteResult> {
  const body = scrubForPublicGithub(input.body, MAX_ISSUE_BODY);
  if (!body) throw new ToolFailure('GitHub issue body cannot be empty after scrubbing.');

  if (input.action === 'comment') {
    const n = input.issueNumber;
    if (!Number.isSafeInteger(n) || n < 1 || n > 999_999_999) throw new ToolFailure('Provide a valid positive issueNumber.');
    // Verify the target is an open issue (not a pull request or closed thread) before posting.
    const existing = await githubRequest<{ state?: string; pull_request?: unknown }>(env, 'GET', `/repos/${GITHUB_REPO}/issues/${n}`);
    if (existing.status === 404) throw new ToolFailure(`GitHub issue #${n} was not found.`);
    if (existing.status !== 200 || !existing.data) throw new ToolFailure(`Could not verify GitHub issue #${n} (HTTP ${existing.status}).`);
    if (existing.data.pull_request) throw new ToolFailure(`#${n} is a pull request, not an issue.`);
    if (existing.data.state !== 'open') throw new ToolFailure(`GitHub issue #${n} is not open; create a new issue instead.`);

    const posted = await githubRequest<{ html_url?: string }>(env, 'POST', `/repos/${GITHUB_REPO}/issues/${n}/comments`, { body });
    if (posted.status !== 201) throw new ToolFailure(`Could not comment on GitHub issue #${n} (HTTP ${posted.status}).`);
    return { action: 'comment', number: n, url: `https://github.com/${GITHUB_REPO}/issues/${n}` };
  }

  const title = scrubForPublicGithub(input.title, MAX_ISSUE_TITLE).replace(/\s+/g, ' ').trim();
  if (!title) throw new ToolFailure('GitHub issue title cannot be empty after scrubbing.');
  const labels = [...new Set<GithubLabel>(['agent-feedback', ...(input.labels ?? []).filter((l): l is GithubLabel => ALLOWED_LABELS.has(l))])];
  const created = await githubRequest<{ number?: number; html_url?: string }>(env, 'POST', `/repos/${GITHUB_REPO}/issues`, { title, body, labels });
  if (created.status !== 201 || typeof created.data?.number !== 'number' || !Number.isSafeInteger(created.data.number) || created.data.number < 1) {
    throw new ToolFailure(`Could not create GitHub issue (HTTP ${created.status}).`);
  }
  const number = created.data.number;
  return { action: 'create', number, url: `https://github.com/${GITHUB_REPO}/issues/${number}` };
}
