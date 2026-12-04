// Reply through forwards: the shared types of src/mailbox/relay/. This file is the contract between its modules:
//   auth.ts     senderCheck, relayAutomatic        (pure: no I/O, no imports outside this folder)
//   content.ts  relayRecipients, quoted-text edits (pure; parse5 only)
//   replies.ts  matching, the job, notices, the setup test (database and sending)
// Nothing here runs unless the workspace has relay_replies_enabled (set by an operator) and the forward has its own switch on.

export type RelayAuthMode = 'dkim' | 'spf_fallback';

/** One header field of the received message, top first. `key` is the field name in lower case, `value` unfolded. */
export type RelayHeader = { key: string; value: string };

/** SES's (or our own mail server's) verdicts for the received message: 'PASS', 'FAIL', 'GRAY', 'PROCESSING_FAILED' or undefined. */
export type RelayVerdicts = { spf?: string; dkim?: string; dmarc?: string };

export type SenderCheckInput = {
  /** Every top-level header field, in message order (top first). */
  headers: RelayHeader[];
  /** The confirmed forward recipient the message must be from, lower case. */
  expected: string;
  /** The envelope sender (SES mail.source), lower case, or null. */
  envelopeFrom: string | null;
  /** SES's own reading of From (mail.commonHeaders.from), when it gave one. */
  sesFrom?: string[];
  verdicts: RelayVerdicts;
  /** Received through Amazon SES, which writes its own Authentication-Results above the message. False for mail our own mail server took. */
  amazon: boolean;
};

/** Why the sender check refused. Stable codes: stored, logged and shown on the forward's page. */
export type SenderCheckFailure =
  | 'MALFORMED_HEADERS'     // a field name that is not RFC 5322 printable ASCII, or more than 200 header fields
  | 'DUPLICATE_HEADERS'     // not exactly one From, Date and Message-ID, or more than one To, Cc, In-Reply-To or References
  | 'FROM_MISMATCH'         // the single From is not exactly `expected`
  | 'DKIM_MISSING'          // no DKIM-Signature whose d= is the From domain, and the SPF fallback does not apply
  | 'DKIM_FAILED'           // the DKIM verdict is not PASS
  | 'DKIM_COVERAGE'         // an aligned signature does not sign from, to, date, message-id and (when present) in-reply-to and references, or limits the body it signs (l=)
  | 'DKIM_UNATTRIBUTED'     // several signatures and nothing shows that the aligned one is the one that passed
  | 'SPF_FALLBACK_REFUSED'; // the fallback's conditions are not all met

/** signer: on the SPF fallback, the d= of the provider's default signature (a tenant's own onmicrosoft.com or gappssmtp.com name). */
export type SenderCheck = { ok: true; mode: RelayAuthMode; signer?: string } | { ok: false; reason: SenderCheckFailure };

/** Who was on the email a copy carried, as stored in mail_forward_copies.snapshot. Addresses are lower case. */
export type CopySnapshot = {
  from: string;
  replyTo: string[];
  to: string[];
  cc: string[];
  /** The business address was on neither To nor Cc of the original: a reply goes to its sender alone. */
  bccOnly: boolean;
  /** The original's Message-ID without angle brackets, or null. */
  messageId: string | null;
  /** The original's References, without angle brackets, oldest first. */
  references: string[];
  subject: string;
};

export type RelayRecipients = { to: string[]; cc: string[]; /** More than 50 in all: nothing is sent. */ over: boolean };

/** At most this many recipients on one relayed reply (mailbox/send.ts sendFromMailbox). */
export const RELAY_RECIPIENT_LIMIT = 50;