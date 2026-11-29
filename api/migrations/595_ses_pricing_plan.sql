SET LOCAL lock_timeout='2s';
-- The SES pricing plan (GetAccount PricingAttributes: CurrentPlan, and NextPlan when a change is scheduled for the next
-- monthly cycle) of a provider account and region, read with every quota sample (src/sending/quota.ts fetchQuota), so it
-- costs no extra GetAccount call. Health warns when a shared pool region is on, or switching to, a plan instead of
-- à la carte (NONE) (src/ses/quota-health.ts, docs/operations.md "SES capacity"). NULL: not read yet.
ALTER TABLE provider_account_limits ADD COLUMN pricing_plan text, ADD COLUMN next_pricing_plan text;
