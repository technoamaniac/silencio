# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's "Report a vulnerability" button on the repository's Security tab, not in a public issue. Include what you found, how to reproduce it and what it lets an attacker do. You will get a reply within a week.

## What is sensitive

silencio decrypts traffic with its own root certificate, so these matter most:

- **The root key** (`ca-key.pem` in the data directory): anyone holding it can impersonate any site to every device that trusts the root. Keep the directory private and never share or commit it.
- **Captured bodies** (`SILENCIO_CAPTURE_DIR`): they hold account data. Turn capture on only while debugging and delete the files afterwards.
- **The admin password** (`SILENCIO_ADMIN_PASSWORD_HASH`): it opens the live feed and device list. `.env` holds only its hash, but anyone with the hash can still try to guess the password offline, so keep `.env` private.

Only the latest release is supported.
