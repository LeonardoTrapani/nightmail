import { DurableObject } from 'cloudflare:workers';
import type { Env } from './env.js';
import { platformBody, type FeedbackReport, type PlatformReply } from './nightmail.js';
import { createHarness } from './agent/opencode.js';
import { spentBy, type Harness, type Usage } from './agent/harness.js';
import { searchDocs } from './agent/docs.js';
import { searchGithubIssues, writeGithubIssue, type GithubWriteResult } from './agent/github.js';
import { ToolFailure } from './agent/tools.js';
import { NUDGE, reportMessage, TRIAGE, triageToolNames, type TriageHost } from './agent/triage.js';
import { agentAnswers } from './ledger.js';
import { log, logError } from './log.js';

// One agent feedback report while the triage agent reads it (agent/triage.ts): the sweep (ledger.ts) claims the report
// from Nightmail and hands it here, and the alarm runs the agent once, in this object's own OpenCode, then removes
// everything this object stored. The object is the report's (named by its conversation), so no report ever shares a
// session with another, or with a customer's conversation. A report that fails here simply has no note: Nightmail may
// hand it out once more after 30 minutes, and staff are emailed about it either way.
// When GITHUB_ISSUES_TOKEN is set, the triage agent may search open issues on anomalyco/nightmail and perform at most
// one scrubbed create/comment per report. Once the note is saved, agentAnswers() runs right away so the customer gets
// an immediate email reply without waiting for the next 5-minute cron sweep.

const REPORT = 'triage:report';
const GITHUB_WRITTEN = 'triage:github-written';
/** How long one reading may take. */
const TURN_MS = 4 * 60_000;
const NOTE_CAUSE_MAX = 1200;
const HOST_GITHUB_LINE = /(?:^|\n)GitHub issue:\s*https:\/\/github\.com\/anomalyco\/nightmail\/issues\/\d+\s*$/gim;

export class SupportTriage extends DurableObject<Env> {
  /** Takes one claimed report and starts reading it (the alarm). False while this object is still reading one. */
  async start(report: FeedbackReport): Promise<boolean> {
    if (await this.ctx.storage.get(REPORT)) return false;
    await this.ctx.storage.put(REPORT, report);
    await this.ctx.storage.setAlarm(Date.now());
    return true;
  }

  override async alarm() {
    const report = await this.ctx.storage.get<FeedbackReport>(REPORT);
    if (!report) return;
    let harness: Harness<TriageHost> | null = null;
    const spent = { turns: 0, costUsd: 0 };
    const githubEnabled = !!this.env.GITHUB_ISSUES_TOKEN?.trim();
    let noted = false;
    let githubOutcome: GithubWriteResult | null = null;
    try {
      harness = await createHarness(this.env, this.ctx.storage, TRIAGE);
      const outcome = await this.read(harness, report, spent, githubEnabled);
      noted = outcome.noted;
      githubOutcome = outcome.github;
      log(noted ? 'info' : 'warn', {
        event: 'triage',
        code: noted ? 'FEEDBACK_TRIAGED' : 'FEEDBACK_TRIAGE_NO_NOTE',
        github: !githubEnabled ? 'unconfigured' : githubOutcome ? githubOutcome.action : 'none',
        issue: githubOutcome?.number,
      });
    } catch (error) {
      logError(error, { event: 'triage', code: 'FEEDBACK_TRIAGE_FAILED' });
    } finally {
      await harness?.close().catch(() => {});
      // What reading it cost, with or without a note: Nightmail adds it to the support AI's spend (api/src/support/ai-cost.ts).
      if (spent.turns || spent.costUsd > 0) {
        const reply = await this.env.BANE.feedbackUsage(report.conversationId, { turns: spent.turns, costUsd: Math.round(spent.costUsd * 1e6) / 1e6 })
          .catch((error: unknown) => { logError(error, { event: 'triage', code: 'TRIAGE_USAGE_NOT_SENT' }, 'warn'); return null; });
        if (reply && reply.status !== 200) log('warn', { event: 'triage', code: 'TRIAGE_USAGE_NOT_SENT', status: reply.status });
      }
      await this.ctx.storage.deleteAll();
    }
    // Kick any due immediate customer reply (question, bug, or docs_gap) now instead of waiting up to 5 minutes for cron.
    if (noted) {
      await agentAnswers(this.env).catch(error => logError(error, { event: 'triage', code: 'AGENT_ANSWER_KICK_FAILED' }, 'warn'));
    }
  }

  /** One turn over the report, and one nudge when it ends without the note. */
  private async read(harness: Harness<TriageHost>, report: FeedbackReport, spent: { turns: number; costUsd: number }, githubEnabled: boolean): Promise<{ noted: boolean; github: GithubWriteResult | null }> {
    const bane = this.env.BANE, id = report.conversationId;
    const tools = triageToolNames(githubEnabled);
    let noted = false;
    const priorWrite = await this.ctx.storage.get<GithubWriteResult | 'pending'>(GITHUB_WRITTEN);
    let githubWrites = priorWrite ? 1 : 0;
    let githubResult: GithubWriteResult | null = priorWrite && priorWrite !== 'pending' ? priorWrite : null;
    const seenIssues = new Set<number>();
    const refused = (reply: PlatformReply) => (reply.body as { error?: { message?: string } } | null)?.error?.message?.slice(0, 300) ?? `Nightmail answered ${reply.status}.`;
    const host: TriageHost = {
      requestTrace: async requestId => {
        const reply = await bane.feedbackRequest(id, requestId);
        if (reply.status === 404) throw new ToolFailure('Not found: nothing is recorded for that request ID in this report’s workspace. It may be wrong, too old, or someone else’s: don’t guess what it did.');
        return platformBody(reply);
      },
      earlierReports: async () => platformBody(await bane.feedbackRelated(id)),
      searchDocs: query => searchDocs(query),
      searchGithubIssues: async query => {
        if (!githubEnabled) throw new ToolFailure('GitHub triage is skipped because GITHUB_ISSUES_TOKEN is not configured.');
        const res = await searchGithubIssues(this.env, query);
        for (const item of res.items) seenIssues.add(item.number);
        return res;
      },
      githubIssue: async input => {
        if (!githubEnabled) throw new ToolFailure('GitHub triage is skipped because GITHUB_ISSUES_TOKEN is not configured.');
        if (input.action === 'comment' && !seenIssues.has(input.issueNumber)) {
          throw new ToolFailure('Refused: call search_github_issues first and only comment on an open issue it returned.');
        }
        // Claim the single write slot synchronously and durably before awaiting so parallel calls and DO retries cannot double-write.
        if (githubWrites >= 1) throw new ToolFailure('Refused: at most one GitHub issue write is allowed per feedback report.');
        githubWrites++;
        await this.ctx.storage.put(GITHUB_WRITTEN, 'pending');
        const result = await writeGithubIssue(this.env, input);
        githubResult = result;
        await this.ctx.storage.put(GITHUB_WRITTEN, result);
        return result;
      },
      writeNote: async note => {
        if (noted) throw new ToolFailure('The note is already saved. End your turn.');
        // Strip any model-forged trailing "GitHub issue:" marker so only a host-verified write stamps it.
        let cause = note.cause.replace(HOST_GITHUB_LINE, '').trim();
        if (githubResult) {
          const suffix = `\nGitHub issue: ${githubResult.url}`;
          cause = cause.length + suffix.length <= NOTE_CAUSE_MAX ? `${cause}${suffix}` : `${cause.slice(0, NOTE_CAUSE_MAX - suffix.length - 1).trimEnd()}…${suffix}`;
        }
        const reply = await bane.feedbackTriage(id, { ...note, cause });
        if (reply.status === 201) { noted = true; return 'Saved: the note is on the ticket. End your turn now.'; }
        if (reply.status === 409) { noted = true; throw new ToolFailure('This report already has its note. End your turn.'); }
        if (reply.status === 422) throw new ToolFailure(`Not saved: ${refused(reply)} Fix it and call write_triage_note again.`);
        throw new ToolFailure('Not saved: Nightmail could not take the note just now. End your turn.');
      },
      hidden: () => [id],
    };
    // Each turn's cost, including one that threw after its model calls began. The reading is one turn; its nudge isn't
    // another (as a conversation counts an email and its nudge).
    const count = (usage: Usage, turns: number) => { spent.turns += turns; spent.costUsd += usage.costUsd; };
    const turn = async (text: string, turns: number) => {
      try { const result = await harness.turn({ text, context: '', tools }, host, () => {}, AbortSignal.timeout(TURN_MS)); count(result.usage, turns); return result; }
      catch (error) { const lost = spentBy(error); if (lost) count(lost, turns); throw error; }
    };
    const first = await turn(reportMessage(report), 1);
    if (!noted && !first.error && !first.refused && !first.aborted) await turn(NUDGE, 0);
    return { noted, github: githubResult };
  }
}
