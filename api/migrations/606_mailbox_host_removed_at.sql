SET LOCAL lock_timeout='2s';
-- Receiving hosts: when the owner removed one (removeHost, or its domain deleted or released: releasedClaimCleanup). Our own
-- inbound mail server answers mail to a removed host "try again later" for 48 hours after its removal, then refuses it
-- (protocol/mx.ts). updated_at can't tell when: every check of a domain rewrites all of its host rows (applyClaim).
-- removed_at is kept by a trigger on every write of a row: set when its status becomes removed (disabled, disabling), left
-- as the statement leaves it while the row stays removed, and cleared when the host is added again.
-- On a live database: one nullable column, and no row is written. Rows removed before this have no removed_at and read as
-- removed long ago. It waits at most 2 seconds for a lock.
ALTER TABLE mailbox_domains ADD COLUMN removed_at timestamptz;
CREATE FUNCTION mailbox_domains_removed_at() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status NOT IN ('disabled','disabling') THEN NEW.removed_at:=NULL;
  ELSIF TG_OP='INSERT' THEN NEW.removed_at:=coalesce(NEW.removed_at,now());
  ELSIF OLD.status NOT IN ('disabled','disabling') THEN NEW.removed_at:=now();
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER mailbox_domains_removed_at BEFORE INSERT OR UPDATE ON mailbox_domains FOR EACH ROW EXECUTE FUNCTION mailbox_domains_removed_at();
