import { SLOW_REQUEST_MS } from '../../log.js';

// Every number the health alerts (src/operator/health/routes.ts), the Health page and the evidence logs decide by, and why. Each was set
// from the incidents of 23 November 2026 (docs/operations.md): low enough that the system would have said so within
// minutes, high enough that a busy hour is not an alert. "Falling behind" means work is waiting longer than it should
// and keeps doing so; a deep queue that drains on time is only busy, and never alerts.
//
// An alert fires once its condition has held for `sustain` ticks in a row (one tick a minute), posts again every
// `remindMinutes` while it lasts if critical. Only a posted, long-lived incident gets a recovery card.

/** The tick itself. */
export const TICK = {
  /** One tick per minute across every process: a second cron or runner within this window does nothing. */
  everySeconds: 45,
  /**
   * Every statement the tick and the counters run, reads and writes alike: a second to get a lock, three to run
   * (src/operator/health/counters.ts WRITE_LIMITS). One that runs out is dropped: a probe's section shows as unknown (its
   * alerts neither open nor clear), a write's sample is lost, and nothing is retried before the next minute.
   */
  statementMs: 3_000, lockMs: 1_000,
  /**
   * Cards per tick, one after the other (Slack takes about one a second from a webhook), each given `postMs`, all of
   * them `postBudgetMs`: critical only, new before cleared before reminders. More new ones than fit become
   * one summary card, so a burst of fifty is six cards, not fifty over eight minutes.
   */
  cards: 6, postMs: 5_000, postBudgetMs: 10_000,
  /** A cleared card Slack refuses is tried again each tick for this long, then given up on (and logged). */
  clearRetryMinutes: 30,
  /** The Health page calls the rollup stale after this: three missed ticks. */
  staleSeconds: 180,
  /** Gone this long before "All clear": one quiet minute between two bad ones is not a recovery. */
  clearMinutes: 3,
  /** Within an hour of a critical recovery, wait for a 15-minute recurrence. Short incidents need no recovery card. */
  flapMinutes: 60, longMinutes: 15,
  /** health_minutes is kept this long; the page shows 15 minutes and no rule looks further back. */
  keepMinutes: 120,
} as const;

/**
 * Cloudflare queues whose messages are the work itself, by the name the minute cron reads them under (src/worker.ts).
 * After #619 the routine lane carries deliveries, opens and clicks; safety decisions have their own priority lane.
 * On 23 Nov a 20-minute routine backlog merited investigation; on 24 Nov even one message read 14 minutes old
 * while fresh batches were completing in seconds. Show ten minutes on Health; page only at thirty for two ticks.
 */
type AgeRule = { warning?: number; critical?: number };
export const QUEUES: Record<string, AgeRule> = {
  feedback: { warning: 600, critical: 1_800 },
  // Bounces, complaints and suppressions bypass routine deliveries. Late safety decisions can release unsafe mail.
  'feedback-priority': { critical: 60 },
};
export const QUEUE = { sustain: 2, remindMinutes: 30 } as const;
/**
 * Queues that carry wake hints for the jobs table, not work: a message says "look at the jobs now" and any consumer
 * that runs takes whatever is due, so their depth and their oldest message say nothing about work waiting. While jobs
 * are due, each consumer keeps its one hint for its whole 45-second stay and sends another as it leaves, so a burst's
 * hints stay queued until the jobs table goes quiet. On 24 November `work` held 40,100 hints, the oldest six hours
 * old, while mailbox.ingest drained 12,400 jobs in an hour: `queue-behind:work` opened and reminded every half hour
 * about nothing. These never alert. Whether work waits is the jobs table's to say (JOBS_LATE below: `jobs-behind`, by
 * the oldest due job of each type, webhook posts included); the hints are on the Health page as information.
 */
export const WAKE_QUEUES: readonly string[] = ['work', 'webhooks'];
/** A dead-letter queue (a name ending in -dlq) alerts on its first message: each one is an event Nightmail gave up on. */
export const DLQ = { depth: 1, sustain: 1, remindMinutes: 360 } as const;

/**
 * The jobs table, by class (migration job_class): a due job (available now, or its lease ran out) has waited this long.
 * On the 23rd, 1,883 mailbox.ingest jobs were 13 minutes late. Jobs scheduled for later are not late and never count.
 */
export const JOBS_LATE: Record<string, AgeRule> = {
  ingest: { warning: 180, critical: 600 },    // A missed turn is visible; ten minutes without receiving due mail needs an operator (13 on the 23rd).
  feedback: { warning: 600, critical: 1_800 }, // Delayed application of reports, as for the routine queue.
  campaign: { warning: 300, critical: 600 },  // A five-minute release delay is worth seeing; ten is a stalled send.
  publish: { warning: 300 },
  hook: { warning: 900 },                     // Customers' endpoints and each owner's turn.
  other: { warning: 600 },
  abuse: {}, abuse_sample: {}, // Measured by outstanding source work, not queue age.
};
/**
 * Direct mail (sent through the API, not a campaign's copies) that is queued and due: the oldest has waited this long
 * for the mail room. A campaign's queue is campaign-slow's to judge. Mail scheduled for later, or waiting out a
 * throttle, is not due and never counts. At most `read` are read a tick, oldest first.
 */
export const DIRECT_MAIL = { warning: 300, critical: 1_800, sustain: 2, remindMinutes: 30, read: 5_000 } as const;
export const JOBS = {
  sustain: 2, remindMinutes: 30,
  /** At most this many due and this many failed jobs are read per tick, newest failures first: the count shows "5,000+". */
  read: 5_000,
  /**
   * Jobs of one type that failed within the last hour (`failedHourMinutes`), by when each failed (a failed job's
   * available_at: src/core/jobs.ts), never by what is still kept: this many in the hour is a bug, not a customer's bad day,
   * and so is `failedNew` within `failedWindowMinutes`. An alert is about what is failing now. Failed jobs are kept
   * for 30 days, so counting the rows kept held an alert open for a month after its cause was fixed: the 1,648
   * mailbox.recoverStaging failures of 11 to 23 November (fixed by #625) would have opened one on the first tick and
   * held it into late December. What is kept is on the Health page, as information. It clears once the last failure
   * is an hour old, and reminds once a day while they keep coming.
   */
  failed: 25, failedHourMinutes: 60, failedNew: 5, failedWindowMinutes: 30, failedRemindMinutes: 1_440,
  /** A failed campaign job strands a customer's send: the first one alerts. */
  failedCampaign: 1,
  /** Webhook posts fail when a customer's endpoint is down; the customer sees that on their own page. Never an alert. */
  failedIgnored: ['operation.webhook', 'mailbox.webhook', 'mailbox.fanout'],
} as const;

/**
 * Running campaigns. A campaign's rate is what happened: recipients released per second, measured from its own cursor
 * over `windowMinutes` of minute samples (and accepted per second from its stored counts, where those move). It is
 * compared with what the campaign is entitled to: the provider account's send rate, times the share of it a workspace
 * of its kind gets (`share`), times the campaign's own rate share. Never with the rate the release planner reads for
 * itself: on the 23rd the planner's number was the quartered one, so every line that quoted it looked right.
 */
export const CAMPAIGNS = {
  windowMinutes: 10,
  /**
   * The share of the account's rate a workspace's campaigns get, as the product means it: a workspace on the shared
   * pool a quarter (migration 047, so one customer's campaign never takes the pool), an exempt first-party workspace
   * and a workspace on its own account all of it (migration 422). Stated here, not read from the planner's view.
   */
  share: { shared: 0.25, exempt: 1, own: 1 },
  /**
   * Releasing below this share of what it is entitled to for the whole window, with nothing it is waiting for: the
   * planner, the dispatcher or the provider is holding it back. Or releasing nothing at all for `stalledMinutes`.
   */
  slowShare: 0.5, stalledMinutes: 5, criticalStalledMinutes: 10, // An unpaced send with no wait and no progress for the entire window.
  /** Rules about rate need this much left to send, in seconds at the planned rate: the last stretch always slows. */
  tailSeconds: 600,
  /**
   * Time left at the measured rate over this many hours, while it releases under `longShare` of what it is entitled to.
   * On the 23rd a 1.8M send released a fifth of what it was entitled to and would have taken 15 hours instead of 3;
   * the card names every rate. A long send at the rate it is entitled to, or at a rate share its owner chose, is
   * slow by choice: its time left is on the Health page, never an alert. After five samples.
   */
  etaHours: 6, etaSamples: 5, longShare: 0.8,
  /** Preparing this long since launch (on the 23rd: 6.5 minutes for 1.8M recipients). */
  preparingSeconds: 300,
  /** Waiting on a quota, the balance or a hold this long. A list probe waits ten minutes by design, so it gets thirty. */
  waitingSeconds: 900, probeSeconds: 1_800,
  /** Waiting on its own daily pace is the customer's choice, and on the ramp's hourly steps by design (a step's hour, then
   *  at most an hour for its results: src/standing-model.ts RAMP): never an alert. */
  waitingIgnored: ['pacing_window', 'ramp', 'link_budget', 'link_listing'],
  remindMinutes: 60,
  /**
   * Bounces and complaints on settled mail (delivered + bounced), once this much has settled: the lines Amazon's own
   * review starts at (5% and 0.1%). While feedback is late the rate on everything sent reads low; this one does not.
   */
  settled: 1_000, bounceRate: 0.05, complaintRate: 0.001,
} as const;

/** Requests, from health_minutes. */
export const REQUESTS = {
  /**
   * A storm: one read route, or one workspace's reads, at this many a minute for three minutes in a row (20 a second).
   * On the 23rd one page asked for /stats 50 times a second for hours. Only GET and HEAD count: a customer sending
   * mail at 20 a second is a customer sending mail, and the send limits govern that. 1,200 is also the default budget
   * of one API key a minute (API_RATE_LIMIT_PER_MINUTE): a key held at its limit for three minutes is a storm, and
   * what it asks beyond the limit is answered 429 and still counted for its route.
   */
  stormPerMinute: 1_200, stormMinutes: 3, stormRemindMinutes: 60,
  /** A request this slow is always logged in full (src/log.ts), whatever the sampling. */
  slowMs: SLOW_REQUEST_MS,
  /**
   * A slow route: any request over `verySlowMs` in five minutes (the 45-second "Send now" of the 23rd), or a p95 over
   * `p95Ms` across at least `p95Requests` requests.
   */
  verySlowMs: 30_000, p95Ms: 5_000, p95Requests: 20, slowRemindMinutes: 60,
  /** Server errors in five minutes: this many and this share of all requests, or `errorsAlways` whatever the share. */
  errors: 10, errorShare: 0.02, errorsAlways: 50, errorRemindMinutes: 30,
  /**
   * Error-level log lines of one code in five minutes, outside request lines (those are the server errors above): a job
   * type that keeps failing, a sweep that keeps throwing. One or two happen; five in five minutes is a run.
   */
  errorLines: 5,
  /** Lines every minute already says on its own, and the health tick's own. */
  errorLinesIgnored: /^(?:QUEUE_BACKLOG_ALERT|HEALTH_[A-Z_]+)$/,
  /**
   * Codes that alert at the first line, critical, and as a failed job's error at the first job. MAILBOX_STAGING_UNDELIVERED
   * (#625): mail arrived for a real workspace and its arrival notice was lost, so nobody would otherwise know.
   * NOTICE_SEND_FAILED (src/auth/notices.ts): an account, billing or standing email was given up on, and its customer
   * was told nothing. MX_DB_UNSUPPORTED (src/protocol/mx.ts): the own MX is on but its database has no transaction_timeout
   * (PostgreSQL before 17), so every message it receives is refused for now.
   */
  errorLinesFirst: ['MAILBOX_STAGING_UNDELIVERED', 'SES_ACCOUNT_SENDING_PAUSED', 'SES_CREDENTIALS_INVALID', 'LINK_HOST_AUTH_FAILED', 'SUPPORT_LOGS_AUTH_FAILED', 'NOTICE_SEND_FAILED', 'MX_DB_UNSUPPORTED'],
  /**
   * A dispatcher shard's run failing (DISPATCHER_RUN_FAILED and its kin) this often in fifteen minutes. One failure
   * heals itself: the shard runs again 15 seconds later and its leased mail is taken back within three minutes. On the
   * 23rd one shard failed 11 times in two hours; three in a quarter of an hour is worth seeing, but these counts span shards and do not prove mail stopped.
   * Warn on Health; a stalled campaign or due work not draining is what pages.
   */
  dispatcherFailures: 3,
  /** A client is counted on its own from this many requests in one 20-second flush (one a second). */
  clientFlush: 20,
} as const;

/**
 * Database errors by SQLSTATE in five minutes, from requests and jobs. Read-only and disk full alert at the first one;
 * the others happen singly in normal running (a client that gave up, two imports of one list) and alert as a run.
 */
export const SQLSTATES: Record<string, { label: string; count: number }> = {
  '25006': { label: 'read-only', count: 1 },
  '53100': { label: 'disk full', count: 1 },
  '53300': { label: 'too many connections', count: 3 },
  '58000': { label: 'pool exhausted', count: 3 },
  '57014': { label: 'statement timeouts', count: 5 },
  '40P01': { label: 'deadlocks', count: 5 },
  '55P03': { label: 'lock timeouts', count: 10 },
};
export const DATABASE = {
  remindMinutes: 15,
  /** Connections in use, of max_connections. Below Hyperdrive's 35/50 origin cap (70%) so saturation warns before queries queue (58000) or Postgres refuses (53300). */
  connectionShare: 0.65, sustain: 2, // Pool occupancy alone is a warning; actual refusals (53300, 58000) page.
  /** A transaction open this long holds back vacuum and may hold locks; migrations and retention finish well inside it. */
  transactionSeconds: 600,
  /** Queries running over 30 seconds, and sessions waiting on a lock: each for two ticks. One long report is not an alert; three at once is a pile-up. */
  slowQueries: 3, lockWaits: 10,
  /**
   * With DATABASE_DISK_GB set: the database's size as a share of the disk. PlanetScale makes the cluster read-only near
   * 95%, as on the 23rd; its own webhook (#586) is the earlier, finer alert, and this one needs nothing from outside.
   */
  diskShare: 0.75, criticalDiskShare: 0.90, diskRemindMinutes: 360, // Plan capacity at 75%; intervene before the 95% write cutoff.
} as const;

/**
 * The support AI's spend (src/support/ai-cost.ts). When a UTC day's model cost reaches dailyLineUsd, Health shows the
 * support-ai-cost warning until the day ends, and the operators' Slack gets one card that day (operator-alerts.ts). An
 * alarm, not a switch: nothing stops answering; the support platform's daily turn caps (support/src/limits.ts) do that.
 * The line is a small share of what the caps allow at worst (1,500 customer turns, 100 general email answers and the
 * triage agent's reads, at what a turn costs): far above an ordinary day, well before a runaway one.
 */
export const SUPPORT_AI = { dailyLineUsd: 50, remindMinutes: 24 * 60 } as const;
/**
 * Content classifier availability (content_screen_calls, migration 397). Critical when a rolling two-minute window has
 * at least `failures` upstream outage outcomes, zero `ok`, across at least `workspaces` distinct workspaces, or when
 * `config.screenSettingIssues` is non-empty.
 */
export const SCREEN = {
  windowMinutes: 2,
  failures: 5,
  workspaces: 2,
  outageOutcomes: ['http_502', 'http_503', 'http_504', 'timeout', 'network', 'invalid'] as readonly string[],
  remindMinutes: 15,
} as const;
export const OVERRIDES = { remindMinutes: 60 } as const;
/**
 * Abuse monitoring (src/operator/abuse/monitor.ts, src/operator/abuse/alerts.ts). An alert is late when it is still unposted an hour after it was
 * stored: its job posts it within minutes, or waits for its level's hourly limit (a burst), so an hour means the channel
 * is behind or refusing; a late high alert is critical. So is one Slack has answered with rateLimitedMost 429s in a row
 * (about half an hour of waits, src/operator/abuse/alerts.ts RATE_LIMIT_*): it keeps waiting, but counts as not delivered from
 * then, however young it is. Stage lag opens at two hours, and clears below 90 minutes or when no work remains.
 * The sample is held when sampleHeldRuns runs in a row (it runs about hourly) set no marks because a session it can't
 * see the start of held the write lock on sent-mail events, or its check failed: a real writer's statement lasts well
 * under a second, so one held run is a chance overlap and three in a row (about three hours) is something lasting
 * (another role writing, a role change that hides our own writers, a broken check); until then each is a log line.
 */
export const ABUSE = { lateMinutes: 60, lagSeconds: 2*3600, clearSeconds: 90*60, remindMinutes: 24 * 60, rateLimitedMost: 6, sampleHeldRuns: 3 } as const;

/**
 * Our own inbound mail server (src/operator/health/mx.ts), read from the minute counts its hosts' records carry, never
 * from sampled lines. Starting points from the operator contract, to be tuned in drills. Each alert is one per host
 * (slot) and condition, so a condition that lasts keeps its key from tick to tick.
 * - unknownSeconds: no record from a host for longer is unknown: shown so, and its counts neither open nor clear an alert.
 * - Every permanent refusal outside the allowlist (PERMANENT, the reason registry's) pages at its first.
 * - Deferrals for our own sake (all 451, and 421, 452 and 454 for the reasons in SERVICE) over a stage's replies in
 *   windowMinutes: more than serviceShare with at least serviceMin, or more than sparseShare with at least sparseMin.
 * - A reason's share of a host's replies in windowMinutes above surgeTimes its share over the last 7 days, by at least
 *   surgeExcess replies (surgeExcessSender for refusals a sender or a network causes), once the 7 days hold baselineMin.
 * - A check (spf, dkim, dmarc, spam, virus) that came to PROCESSING_FAILED for more than notScannedShare of the messages
 *   that reached it in scanMinutes, at least notScannedMin times. Ordinary GRAY is not counted.
 * - stagedMin messages in scanMinutes whose bytes were stored and whose recording was never confirmed.
 * - The host's clock off by more than clockMs on clockTicks ticks; its certificate within certWarnDays or certPageDays.
 */
export const MX = {
  unknownSeconds: 90, windowMinutes: 10, scanMinutes: 15, remindMinutes: 30, readySustain: 2,
  serviceShare: 0.05, serviceMin: 5, sparseShare: 0.5, sparseMin: 3,
  surgeTimes: 3, surgeExcess: 10, surgeExcessSender: 50, baselineDays: 7, baselineMin: 1_000,
  notScannedShare: 0.02, notScannedMin: 3, stagedMin: 5,
  clockMs: 200, clockTicks: 2, certWarnDays: 30, certPageDays: 7,
  /** 421, 452 and 454 reasons that are the server's own state or capacity, not the sender's behaviour or the network. */
  SERVICE: ['out_of_service', 'draining', 'conn_global', 'admission_fault', 'core_state', 'drain_cutoff', 'task_panic', 'task_cancelled', 'id_generation', 'spool_open', 'spool_bytes_global', 'arriving_bytes_global', 'tls_wait_global', 'tls_not_offered'],
  /** Refusals a sender or its network causes (its syntax, its limits, its addresses): a burst of them is common. */
  SENDER: ['conn_ip', 'conn_net', 'arriving_bytes_net', 'tls_wait_net', 'tls_wait_ip', 'message_limit', 'unknown_limit', 'command_limit', 'error_limit', 'rcpt_limit', 'unclaimed', 'rcpt_invalid', 'sender_invalid', 'need_helo', 'need_mail', 'need_rcpt', 'nested_mail', 'timeout_first', 'timeout_command', 'peer_eof'],
  /** Normal outcomes: never a surge. */
  NORMAL: ['ok', 'accepted', 'partial', 'quit', 'reset', 'rehello', 'tls_reset', 'vrfy'],
  /**
   * The only permanent refusals the server may write: gateway/core/src/reason.rs PERMANENT, in the operator contract's
   * words (the acceptance test "own MX health: the allowlist is the gateway's" holds them equal).
   */
  PERMANENT: 'command/500:line_long,line_discard_limit,line_ending,syntax_control,syntax_verb,syntax_helo,syntax_args;mail/500:syntax_mail;rcpt/500:syntax_rcpt;command/502:unsupported_command;mail/503:need_helo,nested_mail;rcpt/503:need_mail;data/503:need_rcpt;mail/553:sender_invalid;rcpt/553:rcpt_invalid;mail/555:mail_param;rcpt/555:rcpt_param;mail/552:size_declared;body/552:size_body,size_excess_close;rcpt/550:rcpt_unrecordable,unclaimed;eod/550:official_virus,builtin_spam,builtin_virus,builtin_nonrole,builtin_mixed',
} as const;
