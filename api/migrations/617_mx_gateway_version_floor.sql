SET LOCAL lock_timeout='2s';
-- Serialize the cutover with committed operator mutations. Older responders could sign the
-- global version even if neither slot ever reported it back. Freeze that server-side history;
-- later claims-only mutations must not invalidate a gateway's recording round.
SELECT pg_advisory_xact_lock(hashtextextended('mx_levers:drain', 0));
CREATE MATERIALIZED VIEW mx_gateway_version_floor AS
  SELECT greatest(coalesce(max(created_version), 0), coalesce(max(ended_version), 0)) AS version FROM mx_levers;
