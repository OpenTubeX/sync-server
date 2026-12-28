# OpenTubeX Sync Server Privacy Policy

Last updated: December 28, 2026

This policy applies to the public OpenTubeX sync server at
[sync.opentubex.org](https://sync.opentubex.org), also reachable as
[sync.d3sox.me](https://sync.d3sox.me). Both addresses use the same service and
account database. Other operators running this open-source software are
responsible for their own privacy notices.

## Summary

- Your device encrypts your sync data with your privacy passphrase before
  uploading it. The server stores only the encrypted data and cannot read it.
- The server can see your account ID, when you sync, which collections you sync,
  and roughly how large they are.
- The server does not store your account name or password in readable form.
- The server contains no advertising or analytics trackers, and we do not sell
  personal data.

## Operator

- Controller: [D3SOX](https://github.com/D3SOX)
- Privacy contact: [privacy@opentubex.org](mailto:privacy@opentubex.org)

The operator is responsible for the data described below. The OpenTubeX project
does not control data processed by independently hosted instances.

## Data we process

### Encrypted data the server cannot read

Your device encrypts the following with your privacy key. The server stores the
encrypted data but never receives your privacy passphrase, privacy key, or the
readable content.

- Synced collections, such as subscriptions, playlists, history, and settings.
- Activity records and requests to open a video on another device, including
  setting names and values, device names, and video details.
- Details of each signed-in device: its name, operating system, system release,
  and architecture.
- The device pairing message, which carries your account name, privacy key,
  privacy salt, a sign-in token, and a six-digit verification code to the new
  device.

The server cannot recover a lost privacy passphrase.

### Data the server can read

**Account.** A random account ID, a value derived from your account name with
HMAC, and a salted Argon2 hash of your password.

**Signed-in devices.** For each login, a random session ID and device ID, the
creation, expiry, and last-active times, and whether the session can read small
encrypted changes. The server updates the last-active time at most once every
five minutes. It signs your sign-in token but does not store it. For a token
issued before sessions were introduced, it derives the session and device IDs
from a SHA-256 hash of the token.

**Sync metadata.** For each collection, its name, revision, and padded size.
Newer clients pad collections to 4 KiB, 16 KiB, or multiples of 64 KiB, and
older ones only to multiples of 64 KiB, so the size shows roughly how much a
collection holds. Compatible clients upload small changes instead of a whole
collection. These are padded in smaller blocks, so their number and size show
roughly how much changed.

**Activity and device request metadata.** An event ID, the creation and expiry
times, the padded size, and for device requests, the receiving device's ID.
Newer clients pad these in 1 KiB blocks instead of 64 KiB, so their size shows
roughly how much changed.

**Device pairing.** While you pair a device, the server keeps a one-time session
ID, a SHA-256 hash of the receiving device's token, its public key and device
IDs, the display name you chose for it, and an expiry time. It adds your account
ID when your signed-in device approves the pairing. At that point the server
creates the new device's sign-in token, so it knows that token. The server
never receives the secret in the QR code or the receiving device's private key.
It can drop or replace the encrypted pairing message, but without the QR code
secret it cannot read it or forge one that the new device accepts.

**Request logs.** The IP address, time, method, path, response status and size,
duration, user agent, and referrer of each request.

### Unencrypted legacy sync

The server keeps unencrypted endpoints for older and non-OpenTubeX clients.
Current OpenTubeX clients do not use them on this server. A client that does can
upload readable subscriptions, groups, playlists, bookmarks, watch history and
progress, and the public YouTube metadata that goes with them. Uploading the
matching encrypted collection removes this data from the active database, but
not right away from existing backups.

## Why we process it

We process this data to create and authenticate accounts, sync data between
your devices, resolve update conflicts, enforce storage limits, run and secure
the service, investigate errors and abuse, and comply with legal obligations.

Where the GDPR applies, providing the sync service is based on Article 6(1)(b).
Security, abuse prevention, and reliable operation are based on the operator's
legitimate interests under Article 6(1)(f). Processing required by law is based
on Article 6(1)(c).

We do not use personal data for advertising or make automated decisions with
legal or similarly significant effects.

## Service providers

- [netcup GmbH](https://www.netcup.com/en/contact/data-privacy) in Germany rents
  out the virtual server that runs the application and database, so it handles
  the stored data and connection information.
- [Hetzner Online GmbH](https://www.hetzner.com/legal/privacy-policy) in the EU
  stores database backups. The server encrypts them before upload, so Hetzner
  cannot read them.
- Cloudflare, Inc. provides DNS, a reverse proxy, DDoS protection, and a tunnel
  through its global network. It handles all HTTP traffic, including login
  requests, but sync data stays encrypted. Cloudflare stores information mainly
  in the United States and the EEA and may process it worldwide. For transfers
  from the EEA, it relies on the EU-U.S. Data Privacy Framework and, where
  needed, the European Commission's Standard Contractual Clauses. See its
  [privacy policy](https://www.cloudflare.com/policies/privacy/) and
  [Data Processing Addendum](https://www.cloudflare.com/cloudflare-customer-dpa/).
- [Pwned Passwords](https://haveibeenpwned.com/Passwords) checks new passwords
  against known data breaches when you register or change your password. The
  server, not your device, sends only the first five hexadecimal characters of
  the password's SHA-1 hash. It never sends your password, account name, or IP
  address. The service returns all matching hash suffixes, so it cannot tell
  which password was checked.

We may disclose data when applicable law or a binding legal request requires
it.

## Retention and deletion

| Data | Kept until |
| --- | --- |
| Account and synced collections | You delete the items or your account |
| Signed-in devices | The one-year sign-in token expires |
| Activity records | 30 days, and only the latest 100 batches within 1 MiB per account |
| Device requests | The receiving device acknowledges it, or 24 hours pass; at most 100 pending per account |
| Device pairing | Pairing completes or is cancelled, or two minutes pass |
| Request logs | Up to seven days |
| Backups | See below |

Background tasks delete expired records, normally within one hour, and expired
pairings within 30 seconds. When you approve a pairing, the new device's session
becomes active only once pairing completes, and the server removes it if the
pairing expires or is cancelled.

Deleting your account removes the account and its data from the active
database. Shared public YouTube metadata may remain.

Signing out a device blocks it right away, but the server keeps an inactive
record until the token would have expired, so an old token cannot sign in
again. Changing your password gives the device you used a new token and signs
out every other session, including sessions the server has not seen yet.

The server creates a database backup every day. It keeps the two most recent
backups itself. The backup provider keeps encrypted copies of the last nine,
plus weekly snapshots of its storage for three weeks, so no copy there is older
than 30 days. Safety copies made during migrations or restores are kept for up to 30 days.
Deleted data may remain in backups until these periods end, or longer when the
law requires it.

## Security

The server hashes passwords, signs sign-in tokens, and supports encryption on
your device. The operator must use HTTPS and protect signing keys, databases,
logs, and backups. No system can guarantee complete security. Encryption on your
device does not hide connection metadata, timing, collection names, or
approximate data size, and it does not protect legacy sync data.

## Your rights

Depending on applicable law, you may request access, correction, deletion,
restriction, objection, or portability. You may also complain to your local data
protection authority. Contact the operator at the address above. The operator
may need to verify that you control the account.

You can also delete your account from OpenTubeX. Do not post passwords, sign-in
tokens, or sync data in public GitHub issues.

We may update this policy when the service or its data practices change. The
date at the top shows the latest version.
