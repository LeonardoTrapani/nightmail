/**
 * How long a pending sign-in holds one of its network's slots (reserve_auth_state, migrations/105_auth_state_slots.sql:
 * 8 at once, each for 11 minutes), so the longest any refusal at that cap asks a caller to wait. Without runtime imports,
 * so the dashboard never holds a sign-in button longer than the API would (app/src/lib/countdown.ts).
 */
export const AUTH_STATE_SECONDS = 660;
/**
 * How long a started sign-in can take to come back: its flow row (state, nonce, PKCE verifier and return URL) and the
 * cookie that ties it to the browser (account-login.ts). Longer than the account service keeps its side, so ours never
 * turns a person away first. A slot above is shorter: it bounds how many sign-ins a network starts, not how long one may
 * take. (The tab that started a sign-in follows the account it returns as for 15 minutes, app/src/data/accounts.ts: a
 * shorter trust in an unauthenticated ?account= than this.)
 */
export const SIGN_IN_SECONDS = 1_800;
