-- The operator audit also records staff acting via MCP. Preserve that channel in the append-only mirror
-- rather than attributing those actions to a script. No change to existing rows or other callers.
CREATE OR REPLACE FUNCTION audit_mirror_operator() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE r jsonb := to_jsonb(NEW);
BEGIN
  INSERT INTO audit_events(at, workspace_id, user_id, actor_type, actor_id, via, action, target_type, target_id, summary, reason, ticket_ref, request_id, internal, retain_until)
  VALUES (coalesce((r->>'at')::timestamptz, now()), nullif(NEW.workspace_id, 'platform'), CASE WHEN NEW.workspace_id = 'platform' THEN NEW.details->>'userId' END,
    'operator', coalesce(r->>'operator_id', r->>'db_actor'), CASE r->>'via' WHEN 'console' THEN 'console' WHEN 'support' THEN 'support' WHEN 'mcp' THEN 'mcp' ELSE 'script' END,
    'operator.' || coalesce(nullif(left(trim(BOTH '_' FROM regexp_replace(lower(NEW.action), '[^a-z]+', '_', 'g')), 50), ''), 'action'),
    CASE WHEN NEW.workspace_id = 'platform' THEN 'user' ELSE 'workspace' END, coalesce(nullif(NEW.workspace_id, 'platform'), NEW.details->>'userId'),
    (SELECT CASE WHEN octet_length(s::text) > 8000 THEN jsonb_build_object('truncated', true) ELSE s END
      FROM jsonb_strip_nulls(jsonb_build_object('details', NEW.details, 'before', r->'before', 'after', r->'after')) s),
    left(coalesce(r->>'reason', NEW.details->>'reason'), 1000), left(r->>'ticket_ref', 200), left(r->>'request_id', 64), true, now() + interval '1 year');
  RETURN NULL;
END $$;
