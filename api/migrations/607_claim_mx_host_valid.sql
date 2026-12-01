SET LOCAL lock_timeout='1s';
-- 606's CHECK on domain_claims.mx_host, validated on its own: SHARE UPDATE EXCLUSIVE, so reads and writes of the claims
-- continue while it scans.
ALTER TABLE domain_claims VALIDATE CONSTRAINT domain_claims_mx_host;
