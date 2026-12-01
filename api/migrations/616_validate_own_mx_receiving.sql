SET LOCAL lock_timeout='1s';
ALTER TABLE domain_claims VALIDATE CONSTRAINT domain_claims_failed_off;
