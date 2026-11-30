-- Test-only Hosted fixture for "hosted screened send over HTTP" (api.acceptance.test.ts), run on a throwaway database the test
-- creates and migrates. Synthetic data only. Derived from the hosted bench seed: what a Hosted shared, regional, screened send needs.
-- Workspace <name>: id 'ws_' || md5('hosted-http-' || name); key 'nm_' || sha256 hex of 'hosted-http-key-' || name (the test
-- rebuilds both); sender domain <domain> (not under example.com: a claim there would be its subdomain, refused as another
-- workspace's), send from sender@<domain>. Pool account 111122223333, region us-east-2 (hosted.env).
--   main     example.com          the screened sends (the mail of gateway/api/fixtures/hosted vector "minimal" among them)
--   warm     hosted-http-warm.example     the harness's warm-up send, so no test pays for the server's first imports
--   paused   hosted-http-paused.example   its shared connection paused: HOSTED_SENDING_PAUSED
--   broke    hosted-http-broke.example    a prepaid balance in debt (a balance of 0 still sends the free allowance): BALANCE_EXHAUSTED
--   limited  hosted-http-limited.example  a daily limit of 1 recipient: SEND_LIMIT_REACHED
BEGIN;
-- The shared pool in the region (regional_sending_connections, migrations 073/081): ready, with its feedback topic.
INSERT INTO provider_pool_regions(region,aws_account_id,feedback_topic_arn,sending_state)
VALUES ('us-east-2','111122223333','arn:aws:sns:us-east-2:111122223333:bane-feedback','ready');
-- The account's SES quota, already known for a year, so nothing wants to ask SES for it.
INSERT INTO provider_account_limits(aws_account_id,region,refresh_after,checked_at,max_send_rate,max_24_hour_send,sent_last_24_hours)
VALUES ('111122223333','us-east-2',now()+interval '1 year',now(),200,5000000,0);
CREATE TEMP TABLE seed ON COMMIT DROP AS
SELECT name, 'ws_' || md5('hosted-http-' || name) AS wid, domain, balance::bigint AS balance, daily_limit::int AS daily_limit,
  'nm_' || encode(sha256(convert_to('hosted-http-key-' || name,'UTF8')),'hex') AS token
FROM (VALUES ('main','example.com',1000000000000,NULL), ('warm','hosted-http-warm.example',1000000000000,NULL),
  ('paused','hosted-http-paused.example',1000000000000,NULL), ('broke','hosted-http-broke.example',-1000000,NULL),
  ('limited','hosted-http-limited.example',1000000000000,1)) AS v(name,domain,balance,daily_limit);
INSERT INTO workspaces(id,name,slug) SELECT wid,'Hosted HTTP ' || name,'hosted-http-' || name FROM seed;
-- Region settings: send_admission refuses REGION_SETTINGS_NOT_INITIALIZED without a default region.
INSERT INTO ses_installation_settings(workspace_id,installation_id,default_region,enabled_regions)
SELECT wid,wid,'us-east-2','["us-east-2"]'::jsonb FROM seed;
-- The shared connection, ready (its trigger mirror_legacy_connection writes the provider_connection_regions row).
INSERT INTO provider_connections(id,workspace_id,kind,state,tenant_state,region,aws_account_id)
SELECT wid,wid,'shared','ready','ready','us-east-2','111122223333' FROM seed;
UPDATE provider_connections SET paused_at=now(), pause_reason='Paused by the hosted HTTP test fixture.' WHERE workspace_id=(SELECT wid FROM seed WHERE name='paused');
-- The sender domain: a verified claim with DMARC and DKIM facts (BULK_DMARC_REQUIRED), and its domain row (binding trigger).
INSERT INTO domain_claims(name,workspace_id,connection_id,sending_state) SELECT domain,wid,wid,'verified' FROM seed;
UPDATE domain_claims SET identity = coalesce(identity,'{}'::jsonb) || jsonb_build_object('dmarc', jsonb_build_object('status','reject','checkedAt',(extract(epoch FROM now())*1000)::bigint),
  'ses', jsonb_build_object('DkimAttributes', jsonb_build_object('SigningEnabled',true,'Status','SUCCESS'))) WHERE workspace_id IN (SELECT wid FROM seed);
INSERT INTO operation_domains(id,name,workspace_id,region) SELECT 'dom_' || md5(domain),domain,wid,'us-east-2' FROM seed;
-- An established sender: graded, standard rules (probationReason NULL); no daily limit but for "limited".
INSERT INTO sender_standing(workspace_id,phase,first_recipients,calibrated_at,score,target,quality,band_limit,daily_limit,step,computed_at,evidence_at)
SELECT wid,'graded',500,now()-interval '30 days',90,90,95,NULL,daily_limit,'ok',now(),now() FROM seed;
-- Billing: prepaid, no saved payment method (no recharge job).
INSERT INTO billing_accounts(workspace_id,mode,balance_uc) SELECT wid,'prepaid',balance FROM seed;
-- One ordinary send key per workspace (hash: sha256 hex of the token, prefix its first 11 characters).
INSERT INTO api_keys(id,workspace_id,name,hash,prefix,permissions,domains)
SELECT 'key_' || md5('hosted-http-key-' || name),wid,'Hosted HTTP key ' || name,encode(sha256(convert_to(token,'UTF8')),'hex'),left(token,11),'["send"]'::jsonb,'[]'::jsonb FROM seed;
-- A suppressed recipient in "main": eligibility refuses it before the screen.
INSERT INTO audience_contacts(id,workspace_id,email,suppressed,suppression_reason) SELECT 'con_' || md5('hosted-http-suppressed'),wid,'suppressed@example.net',true,'bounce' FROM seed WHERE name='main';
COMMIT;
