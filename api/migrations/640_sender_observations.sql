SET LOCAL lock_timeout='2s';
-- Sender observations (src/operator/abuse/sender-observations.ts): new senders whose first mail met a rule's lines (a
-- private setting). Counts, shares and IDs only: never an address, a subject, a domain or any wording. Observation only:
-- nothing on the send path reads these tables, and nothing refuses, holds, slows or limits mail because of them.
-- No foreign key: like the rest of abuse monitoring, it takes no lock on a request table.
--
-- One row per workspace and rule, for the first email its counts met the rule at.
-- - email_count, met_at: which of the workspace's emails that was, and when it was made; observed_at: when the job read it.
-- - evidence: what was measured then.
-- - later_recipients: recipients it sent to on the UTC days after that one, through counted_through (at most 30 days).
--   over_recipients: of those, the ones past per_day on their day: what a limit of per_day would have kept back, had one
--   been in force. over_days: on how many days. None is applied.
CREATE TABLE sender_observations (
  workspace_id text NOT NULL,
  rule text NOT NULL CHECK (rule IN ('FIRST_CONTACT_TRANSACTIONAL','NEW_ACCOUNT_BROADCAST')),
  email_count integer NOT NULL CHECK (email_count > 0),
  met_at timestamptz NOT NULL,
  observed_at timestamptz NOT NULL DEFAULT now(),
  evidence jsonb NOT NULL CHECK (octet_length(evidence::text) <= 2000),
  per_day integer,
  later_recipients bigint NOT NULL DEFAULT 0,
  over_recipients bigint NOT NULL DEFAULT 0,
  over_days integer NOT NULL DEFAULT 0,
  counted_through date,
  PRIMARY KEY (workspace_id, rule)
);
CREATE INDEX sender_observations_page ON sender_observations(observed_at DESC, workspace_id DESC, rule DESC);
-- How far the job has read each new workspace's mail, with the running counts up to there, so each email's content is
-- read once. lines, start_at: a digest of the lines it was read under, and the instant its mail was counted from (when
-- monitoring started, or its last erasure if that is later); under other lines, or from another start, it is read again.
-- done: it has read as many emails as the setting asks for, or found all it looks for.
CREATE TABLE sender_observation_reads (
  workspace_id text PRIMARY KEY,
  lines text NOT NULL,
  start_at timestamptz NOT NULL,
  through_at timestamptz NOT NULL,
  through_id text NOT NULL,
  emails integer NOT NULL DEFAULT 0,
  marketing integer NOT NULL DEFAULT 0,
  plain integer NOT NULL DEFAULT 0,
  unsubscribe integer NOT NULL DEFAULT 0,
  scored integer NOT NULL DEFAULT 0,
  score_sum double precision NOT NULL DEFAULT 0,
  done boolean NOT NULL DEFAULT false,
  read_at timestamptz NOT NULL DEFAULT now()
);