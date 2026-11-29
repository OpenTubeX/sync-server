# OpenTubeX Sync Server Privacy Policy

Last updated: November 29, 2026

This policy applies to the public OpenTubeX sync server at
[sync.opentubex.org](https://sync.opentubex.org), also accessible through
[sync.d3sox.me](https://sync.d3sox.me). Both addresses use the same service and
account database. Other operators running this
open-source software are responsible for their own privacy notices.

## Operator

- Controller: [D3SOX](https://github.com/D3SOX)
- Privacy contact: [privacy@opentubex.org](mailto:privacy@opentubex.org)

The operator is responsible for the data described below. The OpenTubeX project
does not control data processed by independently hosted instances.

## Data we process

**Account data.** The server stores a unique account ID, a deterministic
HMAC-derived value of your account name, and a salted Argon2 password hash. It
does not store your account name or password in plaintext. Each current login
has an account session with a random session ID and device ID, an encrypted device
information record, creation and last-active times, an expiry time, and an
internal session-generation number. Pairing sessions additionally retain a
provisional-state flag until pairing succeeds. The
encrypted record contains the device name, operating system, system release,
and architecture. Your device encrypts it with your privacy key, so the server
cannot read those details. The server signs an authentication token that names
the stored session but does not store the full token in the database. Last-active
times are updated at most once every five minutes. For a still-valid token made
before account sessions were introduced, the server derives stable session and
device IDs from a SHA-256 digest of that token when it is first used. It does not
store the token itself.

**Encrypted sync.** The public server supports encrypted sync, and OpenTubeX
always uses it when the server supports it. Sync data is encrypted on your
device using a separate privacy passphrase. The server stores the encrypted
payload, collection name, revision, account ID, and padded payload size. It
never receives the passphrase or plaintext. The operator can still observe
account activity, request timing, collection names, and approximate data size.
Compatible clients can upload small encrypted changes instead of a whole
collection. These are padded in smaller blocks, so their number and size show
roughly how much changed. The server also records whether each account session
can read these changes.
The server cannot recover a lost privacy passphrase.

**Account activity and device requests.** Compatible clients upload encrypted
activity records and requests to open a video on another device. The server
stores each encrypted payload with an event ID, account ID, recipient device ID
for device requests, and creation and expiry times. Setting names and values,
device display names included in these event payloads, and requested video
details remain encrypted.

**Device pairing.** Secure device pairing temporarily stores a one-time session
ID, SHA-256 recipient-token hash, recipient public key, device identifiers, the
receiving device's user-chosen display name, expiry time, and
an encrypted pairing payload. It adds the account ID when an authenticated
device claims the session. Claiming creates a provisional account session; it
becomes active only when the pairing payload is consumed and is removed if the
pairing expires or is cancelled. Pairing sessions expire after two minutes and
are deleted when they are consumed or cancelled. Poll, consume, and cancel requests send
the raw recipient token in a request header; the server stores only its hash.
The server never receives the QR-only pairing secret, recipient private key,
privacy key, privacy passphrase, or login password. It creates a fresh
authentication token for the receiving device during the claim and therefore
knows that token. The approving device places the token inside the encrypted
relay payload together with the account name, privacy key, privacy salt, and
six-digit verification code. The server can drop or overwrite that ciphertext,
but it cannot decrypt it or forge a valid replacement without the QR-only
secret. A background task deletes expired sessions, normally within 30 seconds
after their two-minute expiry.

**Legacy compatibility.** The server retains plaintext endpoints for older or
non-OpenTubeX clients. Current OpenTubeX clients do not use them on this public
server. A client using these endpoints may send readable subscriptions, groups,
playlists and bookmarks, watch history and progress, and related public YouTube
metadata. Uploading the corresponding encrypted collection removes
account-linked legacy data from the active database, but not immediately from
existing backups.

**Request logs.** The default logger may record IP address, time, method, path,
response status and size, duration, user agent, and referrer. Hosting, proxy,
security, or backup systems may process the same connection data.

The server contains no advertising or analytics trackers.

## Why we process it

We process this data to create and authenticate accounts, synchronize data
between your devices, resolve update conflicts, enforce storage limits, operate
and secure the service, diagnose errors or abuse, and comply with legal
obligations.

Where the GDPR applies, providing the requested sync service is based on
Article 6(1)(b). Security, abuse prevention, and reliable operation are based on
the operator's legitimate interests under Article 6(1)(f). Processing required
by law is based on Article 6(1)(c).

We do not sell personal data, use it for advertising, or make automated
decisions with legal or similarly significant effects.

## Sharing and transfers

The application and database run on a virtual server rented from
[netcup GmbH](https://www.netcup.com/en/contact/data-privacy) in Germany,
which processes the stored data and connection information as a hosting
provider. Encrypted database backups are stored with
[Hetzner Online GmbH](https://www.hetzner.com/legal/privacy-policy) in the EU.
Backups are encrypted on the server before upload, so Hetzner cannot read them.
Cloudflare, Inc. provides DNS, reverse-proxy, DDoS protection, and tunnel
services through its global network. Cloudflare therefore processes connection
information and HTTP traffic as a service provider; encrypted sync payloads
remain ciphertext.
Its policy states that information is stored primarily in the United States
and the EEA and may be processed globally.

For transfers from the EEA, Cloudflare relies on the EU-U.S. Data Privacy
Framework and, where needed, the European Commission's Standard Contractual
Clauses. Details are available in Cloudflare's
[privacy policy](https://www.cloudflare.com/policies/privacy/) and
[Data Processing Addendum](https://www.cloudflare.com/cloudflare-customer-dpa/).

When you register or change your password, the server checks the new password
against known data breaches using the
[Pwned Passwords](https://haveibeenpwned.com/Passwords) service. It sends only
the first five hexadecimal characters of the password's SHA-1 hash, from the
server rather than your device, and never your password, account name, or IP
address. The service returns a list of matching hash suffixes, so it cannot
tell which password was checked.

We may disclose data when required by applicable law or a binding legal
request.

## Retention and deletion

Account data and synced collections remain in the active database until you
delete individual items or your account. Account deletion removes the account
and its linked data from the active database. Shared public YouTube metadata may
remain.

Encrypted activity is limited to the latest 100 batches per account and expires
after 30 days. Pending device requests are limited to 100 per account and expire
after 24 hours; a recipient's acknowledgment deletes its request. Expired event
records are removed by a background task, normally within one hour.

Account sessions remain until their one-year authentication token expires.
Revocation prevents authentication immediately but retains the session as a
tombstone until expiry so a legacy token cannot recreate it. A background task
deletes expired records, normally within one hour. Changing an account password
rotates the requesting device's token, advances the account's session generation,
and revokes every previous session, including concurrent logins and legacy tokens
that the server has not seen yet.

- Request logs are retained for up to seven days.
- A database backup is created daily. The five most recent backups are kept
  on the server, and encrypted copies of the last 30 daily backups are kept
  with the backup provider. Temporary migration or restore safety copies are
  retained for up to 30 days.

Deleted data may remain in these backups until the applicable retention period
ends, or longer when required by law.

## Security

The server uses password hashing and signed authentication tokens, and supports
client-side encryption. Operators must use HTTPS and protect signing keys,
databases, logs, and backups. No system can guarantee absolute security.
Client-side encryption does not hide connection metadata, timing, collection
names, or approximate data size, and it does not protect legacy sync data.

## Your rights

Depending on applicable law, you may request access, correction, deletion,
restriction, objection, or portability. You may also complain to your local
data protection authority. Contact the operator using the details listed above;
the operator may need to verify that you control the account.

You can also delete your account through the authenticated account-deletion
endpoint. To avoid exposing sensitive information, do not post passwords,
authentication tokens, or sync data in public GitHub issues.

We may update this policy when the service or its data practices change. The
date at the top identifies the latest version.
