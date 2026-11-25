-- 0.21: a shared mailbox server keeps each owner's things apart.
--
-- inboxes.owner: the owner (tag) whose device held mail for the inbox.
-- NULL for inboxes from before this, which count as the first owner's
-- (the one who paired first), as do inboxes held from the command line or
-- copied from a sibling.
ALTER TABLE inboxes ADD COLUMN owner TEXT;
