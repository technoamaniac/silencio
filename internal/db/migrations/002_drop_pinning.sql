-- Certificate pinning is no longer learned or passed through, so its table and counter go.
DROP TABLE pinned_hosts;

ALTER TABLE hours DROP COLUMN passthrough;
