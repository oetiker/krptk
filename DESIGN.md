# krptk — encrypted per-user storage for PWAs

*Design draft, 2027-01-01*

krptk gives a PWA a place to keep per-user data that survives the browser —
cleared site data, a new device, a lost phone — without the app growing a
backend. One small server, shared by any number of apps, storing only
ciphertext it cannot read.

Three objectives drive every decision in this document. Where they conflict,
they are ranked in this order:

1. **Encrypted per-user storage that a PWA can adopt in a few lines.**
   The data is unreadable to the server; adoption cost is near zero.
2. **Low liability for the operator, and lawful data handling.**
   The operator holds no keys to user content and no contact details in the
   data plane, and can act on notice.
3. **A path to charging** — app builders for all their users, end users for more
   devices — without redesigning anything.

Objective 3 is new to this draft and it is not merely additive: it forces
usage metering and entitlement-based quota into v1, and it settles the
question of whether the operator hosts the public at all. See
[Objective 3](#objective-3-a-path-to-charging).

Supporting documents, split out to keep this one readable:

- [SDK.md](SDK.md) — adapters, the cache adapter, sync engine internals.
- [DEPLOYMENT.md](DEPLOYMENT.md) — Kubernetes, storage, backup and restore,
  management UI, operator runbooks.

---

# Objective 1: encrypted storage a PWA can adopt in a few lines

## Core idea

**A background replicator for browser storage, backed by one dumb server.**
Apps keep using `localStorage`/IndexedDB as they do today; krptk mirrors that
storage — encrypted client-side — to a server that only stores opaque
ciphertext keyed by `(user, app, record-key)`.

```
 ┌──────────────── browser ────────────────┐      ┌──── your k8s cluster ────┐
 │ PWA code                                │      │                          │
 │   ↕ (unchanged reads/writes)            │      │  krptk (single binary)   │
 │ localStorage · IndexedDB · Dexie        │      │  auth · quotas · metering│
 │   ↕ adapters observe + apply            │      │  versioned KV + CAS      │
 │ krptk SDK — WebCrypto, outbox           │◄────►│  admin UI                │
 │ service worker: background sync ────────┼HTTPS─┤  SQLite + blob dir (PVC) │
 └─────────────────────────────────────────┘ +SSE └──────────────────────────┘
```

Keeping the server ignorant does three jobs at once:

- The server codebase stays tiny — a versioned key-value store with quotas,
  auth and usage accounting, nothing app-specific. New PWA = new `appId`,
  zero server changes.
- Operator liability drops: the operator *cannot* read user data, so there is
  little worth stealing on the box (objective 2).
- The largest abuse vector disappears structurally: there are **no public,
  unauthenticated reads of user data**. Records are fetchable only by the
  account that wrote them, so the service is useless as a malware CDN, piracy
  host or image dump. (The one unauthenticated read is a small, fixed-size
  [unlock slot](#unlock-slots), which carries no app data.)

## The positioning: not another storage API

krptk is not "an API to port your app to" — it is a replicator for the
storage the PWA already uses. Each adapter exposes **the same API as the store
it replaces**, so the app points at the adapter object instead of the global
and keeps reading and writing exactly as before:

```ts
import { krptk } from "@krptk/client";

const sync = await krptk.attach({
  server: "https://store.example.org",
  appId:  "myapp",
  stores: [
    krptk.localStorage({ prefix: "myapp:" }),       // mirror these keys
    krptk.idbKeyval({ store: "notes" }),            // ...and this idb store
    krptk.dexie(db, { tables: ["notes", "tags"] }), // ...and these tables
  ],
});

sync.on("status", s => badge.render(s));  // synced | pending | offline | …
sync.on("remote", keys => rerender());    // another device changed things
```

Three consequences, and they are the reason for this framing: retrofitting an
existing app is a few lines rather than a rewrite; the app is **local-first**
by construction, since reads and writes never wait on the network; and the app
keeps working unchanged if krptk is absent or the user never signs up — sync
is an optional feature, not a dependency.

Adapters cover `localStorage`, `idb-keyval`, Dexie tables, raw IndexedDB, and
(later) OPFS files, plus a cache adapter for datasets larger than the browser
allows. Details in [SDK.md](SDK.md).

## Identity and keys

No emails, no passwords, no server-side password database — and **no identity
shared between apps**. Every app has its own account, its own master key and
its own devices for each user.

### One account per app, one origin per app

A PWA can only be isolated from another PWA if nothing it holds opens the other
one. A phrase shared between apps cannot provide that, since every app the user
types it into could derive all the keys. So an account belongs to exactly one
app, and the server cannot link one person's accounts in two apps by their ids.

The browser's own boundary is the origin (scheme, host, port), not the path.
Therefore **every app MUST be served from an origin of its own**, e.g.
`notes.example.org` and `quiz.example.org`, never `example.org/notes` and
`example.org/quiz`. Registering an `appId` binds it to its origins, and an
origin belongs to at most one `appId`.

Choose the origin before attaching krptk: browser storage does not follow an
app to a new origin, and passkeys are bound to the domain too. An app that has
to move needs an export and import step for its existing users.

### Master key and keyring

```
masterKey[g] = random 256 bits           # per account; g = key generation, from 1
nameKey      = random 256 bits           # per account; never rotated

wrapKey[g]   = HKDF(masterKey[g], "krptk/v1/wrap")
metaKey[g]   = HKDF(masterKey[g], "krptk/v1/meta")
ringKey[g]   = HKDF(masterKey[g], "krptk/v1/keyring")

keyring      = AES-256-GCM(ringKey[g], random nonce,
                 { keyringVersion, nameKey, masterKey[1..g-1], slot list })
```

The master key is random, not derived from anything the user knows. That is
what makes every way of unlocking it replaceable. The keyring is one small
encrypted record that carries older master keys, the name key and the
authenticated list of slots.

### Unlock slots

As with LUKS key slots, the current master key is stored several times on the
server, each copy wrapped for a different way of unlocking it:

| Slot type | Secret comes from | Purpose |
|---|---|---|
| `device` | X25519 and Ed25519 keypairs generated non-extractable in the browser | Everyday use; one per linked device |
| `phrase` | 12-word phrase, 128 random bits (BIP39 wordlist) | Recovery |
| `passkey` | WebAuthn PRF output | New device or recovery without typing |

```
slotSecret → HKDF "krptk/v1/slot/id"     → slotId           # unguessable, 256 bits
           → HKDF "krptk/v1/slot/wrap"   → X25519 keypair   # receives the master key
           → HKDF "krptk/v1/slot/login"  → Ed25519 keypair  # signs logins

slot = { slotId, type, g, wrapPub, loginPub, ephemeralPub, wrappedMasterKey }
```

Device slots skip the derivation: random `slotId`, keypairs generated directly.
The master key is wrapped with AES-KW under a key derived by X25519 between a
fresh ephemeral key and `wrapPub`, then HKDF bound to the `slotId`.

- **Slots are public-key based so that rotation works.** A device replacing the
  master key can re-wrap it for the phrase and passkey slots without the user
  having to produce the phrase or the passkey.
- **The slot list is authenticated.** A device wraps a new master key only for
  slots listed in the keyring, never for a slot the server merely presents.
- **Slots require high-entropy secrets.** There is no slot type for a
  user-chosen password, because a copy of the database would allow offline
  guessing.
- **Slot type is an open enumeration.** Unknown types are preserved and ignored,
  so new types can be added without a migration.

### Life cycle

- **First use**: the app creates the account with a single `device` slot. The
  user sees nothing.
- **Not recoverable yet**: until a second slot exists, the SDK reports the
  account as `not-recoverable`, and the app says so plainly. Once there is data
  worth keeping, it asks the user to add a passkey or save a phrase.
- **New device**: the phrase or passkey yields the `slotId`; the client fetches
  that slot, unwraps the master key, and enrolls its own `device` slot with a
  request signed by the slot's login key.
- **Replacing the phrase**: any linked device can create a new phrase slot. The
  old one ends at once or after a waiting period, see
  [who may remove what](#who-may-remove-what). Nothing is re-encrypted.
- **Removing a device**: delete its slot, which ends its login and revokes its
  tokens at once, then rotate the master key. Data the device has already
  downloaded cannot be recalled.
- **Rotation**: create `masterKey[g+1]`, write a new keyring, re-wrap for the
  remaining slots. New writes use `g+1`; older records stay readable through
  the keyring and need no re-encryption. The three steps are one atomic request,
  conditional on the current `keyringVersion`.
- **A leaked phrase**: remove its slot and any linked device the user does not
  recognize, then rotate. Whoever used the phrase may have read everything up to
  that point. Removing it at once takes another recovery slot, which is why the
  SDK recommends having both a passkey and a phrase.

### Passkeys first, phrase as backup

A passkey is the slot the SDK offers first, because it needs no typing and
nothing to write down. The phrase is offered as an additional backup, and as the
only recovery slot where a passkey gives no key.

First tests with the [test page](https://github.com/oetiker/krptk-passkey-test)
around New Year 2027, each comparing a code derived from the PRF output:

| Test | Result |
|---|---|
| Firefox 162 on macOS: create, then unlock | same key, already available on creation |
| Same passkey on an iPhone, synced | same key |
| Android, and an Apple passkey used on Android through the QR code | **not tested yet** |

This is a small sample: one person's Apple devices and account. Android, older
systems, other password managers and security keys may behave differently, so the
SDK **must check that a key was actually returned** before it reports a passkey as a
recovery slot. If creation returns none, it asks for one unlock and checks again.

The passkey provider becomes part of the security: whoever takes over the Apple or
Google account *and* gets at the passkeys synced in it can open the krptk data. The
transparency note says so. Users who do not want that can use the phrase alone.

### Who may remove what

A stolen unlocked phone must not be able to lock its owner out, and an owner who
lost the phrase must be able to replace it. To the server both look the same: a
linked device asks to remove a recovery slot. Time tells them apart, so `phrase`
and `passkey` slots (**recovery slots**) outrank `device` slots:

| Action | Authorized by a device only | Authorized by a recovery slot |
|---|---|---|
| Remove a device | at once | at once |
| Remove a recovery slot | after 7 days | at once |
| Delete the account | after 7 days | at once |

- **During the waiting period** the slot keeps working and every linked device
  shows a warning. Any recovery slot with full rights can cancel the request. A
  device cannot, or a thief could block the owner's requests.
- **A new recovery slot is on probation for 7 days.** It opens the data from the
  start, but until then it has only the rights of a device. Otherwise a stolen
  phone could add its own phrase and outrank the owner.
- **Removing a device also undoes what it started**: its pending requests and any
  recovery slot it added that is still on probation. The server therefore records
  for every slot when it was added and by which slot.
- **Rotation cannot drop a slot.** The server rejects a new keyring request that
  leaves out a recovery slot whose removal is not authorized.
- **Rotation cannot silently break a slot.** A faulty or hostile device could wrap
  garbage for the phrase, and the server cannot tell. So the server keeps the
  previous wrapped key and keyring for each recovery slot until that slot has
  opened the new one and confirmed it with its login key. If the new one does not
  open, the client uses the kept copy, writes a new keyring with a higher version,
  and the devices upload their local copies of records nobody can read any more.
- The operator has no function to shorten a waiting period.

**What this does not solve.** Until it is removed, a stolen unlocked phone can read
what the app can read, and change or delete records. If its passcode is known too,
the thief may be able to use its passkey. A leaked phrase gives full control of the
account. Without any recovery slot, whichever device acts first wins, which is one
more reason to ask users for one early.

**The remaining downside**: lose every slot and the data is gone. The operator
cannot reset anything. The aim of the slots is to make that rare.

### Records

```
keyId      = HMAC-SHA256(nameKey, name)          # what the server sees as the key

contentKey = random 256 bits                     # fresh on every write
header     = { formatVersion, algorithmIds, keyId, version, chunkIndex, chunkCount }
ciphertext = AES-256-GCM(contentKey, nonce = chunkIndex, padded value, aad = header)
wrap       = { g, AES-KW(wrapKey[g], contentKey) }

meta       = { g, nonce, AES-256-GCM(metaKey[g], random nonce,
                 { name, deleted }, aad = { formatVersion, keyId, version }) }
```

- A fresh content key per write means the nonce never repeats under a given key.
  Chunks of one value share its content key, so the **chunk index is the
  nonce**. The constant-nonce shortcut is valid only for single-chunk values.
- The header is authenticated, so ciphertext cannot be moved to another key,
  version or chunk position, and a value cannot be truncated unnoticed.
- `wrap` is outside the authenticated header, so it can be replaced without
  touching the content.
- `meta` travels in the change feed. It gives clients the readable name, and it
  authenticates deletions: a deletion is a `meta` block with `deleted` set and a
  higher version. Clients ignore deletion markers that do not verify.
- `nameKey` survives rotation, because changing it would rename every record. A
  removed device can still compute key ids, but can no longer log in to use them.
- Values and names are padded before encryption. The padding steps are SDK
  policy; the length field that makes them possible is part of the format.

**Why wrapping rather than deriving the content key from the key name** —
deriving is simpler but welds every record to one key forever: sharing one
record would mean handing over that key, and rotating it would mean
re-encrypting every byte the user owns. With a wrapped content key, sharing is
rewrapping one small key to a recipient's public key, and rotation leaves
content alone. Same cost today; the difference between v2 features being
additive and being a migration.

## Crypto: WebCrypto in the browser, Rust natively

The browser data path uses **WebCrypto (`SubtleCrypto`)**, not crypto compiled
to WASM, for one dominant reason and two supporting ones:

1. **Non-extractable keys.** A `CryptoKey` marked non-extractable can be used but
   not read, and `CryptoKey` objects are structured-cloneable, so they can be
   stored in IndexedDB directly. This is defense in depth, not a boundary: a
   script running in the app's origin can still use the handles and read the
   app's local data. With WASM the key would sit in linear memory permanently.
2. **Speed** — AES-GCM through native AES-NI code, roughly an order of
   magnitude faster than a WASM stream cipher on large blobs, off the JS heap.
3. **Bundle size** — zero bytes for the primitives.

Everything needed is available: `HKDF`, `HMAC`, `AES-GCM`, `AES-KW`, `X25519`
for slots and later for sharing, `Ed25519` for logins.

Three accepted costs:

- **XChaCha20-Poly1305 is out** — WebCrypto doesn't offer it. AES-GCM with a
  fresh per-write key is equally sound and neutralizes the short-nonce
  weakness.
- **Some raw key bytes exist briefly.** WebCrypto cannot derive an Ed25519 or
  X25519 key, or further HKDF input, directly from HKDF. Those steps go through
  `deriveBits` and an import. Creating, linking or rotating slots likewise needs
  the raw master key for a moment. The SDK confines this to one small module,
  overwrites the buffers afterwards, and never persists raw key bytes. In
  everyday use only non-extractable handles are loaded.
- **The recovery phrase is shown once.** It is not stored, so it cannot be
  displayed again. That is harmless, since any linked device can issue a new one.

Each record is encrypted on its own. In Node on a desktop machine, encrypting
10,000 records of 300 bytes, each with a fresh wrapped key, took about 0.2 s.
Phones will be slower and must be measured in milestone 1. Requests, not
encryption, are what needs [batching](#batch-writes).

## Auth flow

Signed challenge, then a cheap bearer token for the hot path:

1. `POST /v1/auth/challenge` → random nonce.
2. Client signs `nonce ‖ serverOrigin ‖ appId ‖ slotId` with the slot's login
   key, `POST /v1/auth/token` → short-lived (≈1 h) opaque bearer token.
3. Data requests carry `Authorization: Bearer …`; the SDK refreshes
   transparently.

Binding the server origin into the signature stops a hostile server replaying
a login against another krptk instance. A token is valid for one account, one
app and one device, and is revoked when that device's slot is removed. Tokens
obtained through a `phrase` or `passkey` slot can only read the keyring and
manage slots; data access needs a `device` slot.

The account id is random and assigned at registration. It is not derived from a
key, so that every key can be replaced.

`GET /v1/slots/{slotId}` works without a login, because a new device needs the
slot before it can log in. Slot ids are unguessable, the response has a small
fixed maximum size, unknown ids return a uniform `404`, and the endpoint is rate
limited per address.

## Data model and sync

The primitive is a **versioned KV store with compare-and-swap and a change
feed** — deliberately *not* a sync engine, so the server stays generic:

- Namespace `account / keyId`, where the account belongs to one app and key ids
  are **required to be opaque fixed-length values** (a keyed hash of the whole
  name). The server sees no names, no folders and no hierarchy.
- Every record has a **`version`**, chosen by the client and authenticated in
  the header and the meta block. The server separately assigns each accepted
  write a **`seq`**, increasing per account, which only orders the change feed.
- Writes are CAS: `PUT … If-Version: N` returns `409` if the stored version is
  not `N`. The new version must be higher than `N`; the server checks this
  against the header. The client reads, merges, retries.
- `GET /kv?since=<cursor>` returns everything changed after a cursor — the
  pull half of sync — with key id, version, size and the encrypted meta block,
  but not the value. That lets a client hold a full, readable index of a dataset
  it hasn't downloaded. An SSE endpoint pushes "something changed" pokes.
- Deletes write authenticated tombstones, kept ~30 days, so offline devices
  converge.

### Batch writes

`POST /batch` carries many writes in one request. **Batching applies to the
request, never to the stored record**: every item keeps its own encryption,
version and `If-Version` check, and gets its own result. A batch is not a
transaction; some items can succeed while others return a conflict. Two devices
editing different records never conflict with each other.

### Freshness and restores

Encryption proves who wrote a record, not that it is the latest one. Two rules
cover that:

- **Clients remember.** A device stores the highest version it has seen per
  record and for the keyring, and never replaces it with a lower one. A lower
  version is reported, not applied.
- **The server announces restores.** The server has a random **store epoch**,
  which every feed response carries and every cursor contains. Restoring a
  backup changes the epoch.

What a device does when its cursor is refused (`410` with a reason):

| Reason | Meaning | Records the device has synced before, but which are missing on the server |
|---|---|---|
| `epoch-changed` | The server was restored from a backup | Upload them again. Also upload records where the device has the higher version |
| `cursor-expired` | The device was offline for longer than tombstones are kept | Delete them locally |

Both start with a full comparison against the change feed. Local edits that were
never synced are kept and uploaded in either case. If both reasons apply,
`epoch-changed` wins: a deleted record may then come back, which is better than
losing one. Two devices uploading the same version with different content is an
ordinary conflict.

**What this does not cover**: a device linked for the first time has no memory
and cannot tell that a server is showing it an old state, and no device can tell
that a record it has never seen is being withheld. If krptk servers are ever run
by third parties, a signed summary of the whole account is the next step; it can
be added as one more record. Since the server is published under the AGPL, this is
likely to happen, so it is planned for milestone 3.

### Conflicts

Merging is the app's problem by design, and a solved one: store a **Yjs or
Automerge document per record** and merging on CAS conflict is conflict-free;
last-write-wins per record is fine for simple cases. The SDK offers both; the
server knows about neither. With last-write-wins, the SDK keeps the losing
version locally for a while and tells the app, so no edit disappears silently.

Blob size is capped (default 4 MB); larger values are chunked client-side.

## API sketch

```
POST   /v1/register                      {appId, deviceSlot, keyring, pow, devSig?} → {accountId}
POST   /v1/auth/challenge                → {nonce}
POST   /v1/auth/token                    {slotId, signature} → {token, ttl}

GET    /v1/slots/{slotId}                → slot, kept previous copy (no login; rate limited)
POST   /v1/slots/{slotId}/confirm        {g}  (signed by that slot: "I can open this")
DELETE /v1/slots/{slotId}                (signed) → done | {effectiveAt}
DELETE /v1/slots/{slotId}/removal        (signed by a recovery slot; cancels a pending removal)
GET    /v1/keyring                       → keyring, slots
PUT    /v1/keyring                       If-Version: N  {keyring, slots}  (atomic; rotation too)

GET    /v1/kv/{keyId}                    → blob, ETag: <version>
PUT    /v1/kv/{keyId}                    If-Version: N   (CAS; 409 on conflict)
DELETE /v1/kv/{keyId}                    If-Version: N   {meta}
POST   /v1/batch                         [{op, keyId, ifVersion, …}] → [result per item]
GET    /v1/kv?since=<cursor>             → change list (key ids, versions, sizes, meta), epoch
GET    /v1/events                        SSE change notifications

GET    /v1/account                       → usage, quota, entitlements, notices
POST   /v1/account/billing-session       (signed) → PSP portal/checkout URL
DELETE /v1/account                       (signed; full erasure) → done | {effectiveAt}
DELETE /v1/account/deletion              (signed by a recovery slot; cancels a pending deletion)
```

The token determines account and app, so neither appears in the path.

Admin endpoints live on a separate listener and back the management UI: list
accounts by usage, adjust quotas, mint app pools, freeze or delete accounts
and apps. The admin sees sizes and timestamps, never plaintext. See
[DEPLOYMENT.md](DEPLOYMENT.md).

---

# Objective 2: low operator liability, lawful data handling

The operator hosts anonymous members of the public who use other people's
apps. Everything in this section follows from that, and none of the comfort of
"a private store for people I know" applies.

*(Design guidance, not legal advice. What the design can do is provide the
levers any regime expects: no keys, no ability to read, no contact details at
rest, and a working takedown path. One legal review is still required —
see [Open questions](#open-questions).)*

## The cleartext guard

**What we claim**, in these words, wherever the subject comes up:

> The official SDK encrypts everything before upload. The operator holds no
> keys. The server rejects data that is not in krptk format. That check catches
> mistakes; it does not stop someone who deliberately circumvents it.

What limits the operator's liability is that there are no keys, no public reads,
and a way to freeze or delete on notice. The guard supports that position by
catching broken or careless apps early:

- **Format check, a hard gate.** A record is accepted only if it *is* a krptk
  record: magic bytes, format version, algorithm ids, wrapped-key length,
  chunk-table consistency, body length matching AEAD tag overhead. An allowlist,
  not a blocklist — a JPEG, PNG, HEIC, PDF, MP4 or UTF-8 string fails at the
  first byte. Failure returns `422`.
- **Entropy check, for larger records only.** It catches an app that puts
  unencrypted content behind a valid header. Records below 4 KB are not tested,
  since the result would mean little. The threshold must be strict enough that
  valid ciphertext is practically never rejected (target: fewer than one false
  alarm in 10⁹ records), and a CI test holds it to that with random data. A
  rejection has its own error code, so the SDK can report it as such.
- **Every chunk carries its own header**, so chunk #7 of a photo must be a
  valid krptk chunk in its own right.
- **Opaque key ids, enforced.** `photos/2019-ibiza/nude-01.jpg` as a key name
  would put readable content on disk even if values are encrypted. Key ids are
  fixed-length keyed hashes; the readable name exists only inside the encrypted
  meta block. Queries by prefix, pinning and prefetch are resolved on the client.
- **Format sniffing as a tripwire, not a gate.** Cheap magic-byte matching
  purely so a rejection logs as "an app tried to upload a JPEG" rather than
  "malformed record". That is the signal the admin UI needs.

Enforcement is a per-app flag (`require_encrypted`, **on by default**).

**What remains visible to the operator**: record counts, padded sizes, the number
of devices, and the times of writes and logins. For an app used daily, those times show when someone
uses it. The transparency note says so.

**The server must also never render what it stores.** Every blob response is
`Content-Type: application/octet-stream` regardless of what any client
claimed, plus `Content-Disposition: attachment`, `X-Content-Type-Options:
nosniff` and a restrictive CSP. The server never stores or echoes a
client-supplied content type and does **no image processing whatsoever** — no
thumbnailing, no dimension probing, no conversion, all of which require
plaintext. With no unauthenticated read path for records, the service cannot
function as an image host even if something slipped past validation. App-side, the
matching rule: **thumbnails and previews are content too**, and the SDK's
adapters treat derived media exactly like source media.

**Continuously checked.** The scrub job re-validates that every stored record
still parses as a krptk record and, where applicable, passes the entropy check,
alongside verifying BLAKE3 checksums. Results go to a Prometheus metric and the
admin UI. A short transparency note in the repo (what is stored, what is checked
and what that check cannot do, what the operator can and cannot see) is what you
hand to anyone who asks.

## No personal data in the data plane

By decision, the storage service holds **no name, no email address, no
contactable identifier of any kind**. An account is a random id, the public
keys of its slots, byte counts, and timestamps. This is what keeps volume snapshots and offsite copies
boring, keeps erasure a row delete, and keeps the transparency note short.

Two consequences to design around rather than discover:

- **There is no channel to users.** Operator-to-user messages ride the API:
  `/v1/account` carries a `notices` list (quota nearly full, app frozen,
  entitlement lapsed, planned maintenance), the SDK exposes it, the app shows it on next
  open. Unsuitable for anything urgent or for reaching someone who never
  returns — but those are the cases where holding an address wouldn't have
  helped much either.
- **Payment is the one place identity appears**, and it is held by the payment
  provider, never by krptk. See
  [entitlements, not customers](#entitlements-not-customers).

**Log as little as possible, deliberately.** Metadata sufficient to answer a
lawful request (account creation time, usage history, action audit) with short
retention. Extensive IP logging is itself a privacy liability.

Earlier drafts included optional email enrollment — an address verified once,
discarded, and reduced to a peppered per-app HMAC handle — to buy Sybil
resistance as a quota tier. **That is now recommended for deletion**: it buys
uniqueness, a paid tier buys uniqueness better (see
[what payment replaces](#what-payment-replaces)), and it costs SMTP, a pepper
outside the volume, lazy pepper rotation, pseudonymous-personal-data scope
under data-protection law, and an onboarding step. The construction is
recorded in [DEPLOYMENT.md](DEPLOYMENT.md#appendix-email-enrollment-not-recommended)
in case a specific app ever needs it.

## Who is responsible for what

Charging changes this, which is why it belongs here rather than in a legal
appendix. Two arrangements, and they are not the same paperwork:

- **App owner pays.** The app developer is the data **controller**; krptk is
  their **processor**. This needs a processing agreement per app owner, a
  sub-processor disclosure (hosting, payment provider), and data subject requests
  arriving through the developer, who is the one with a user relationship.
  Liability is contractual and bounded.
- **End user pays krptk directly** (per-app opt-in). krptk becomes a controller
  for that billing and account relationship, even while remaining a blind store
  for the content. That means an information notice to the user, a direct data
  subject request path, and consumer contract terms.

Both exist, see [who can lift which limit](#limits-and-who-can-lift-them). End-user billing
stays an app-level opt-in and can be left out entirely if the legal review finds
the consumer obligations out of proportion.

The **app operator agreement** (short, plain) is the human half of the
technical controls: developers present terms to their users, name an abuse
contact, and respond when something is forwarded. With anonymous end users,
this is what actually distributes responsibility.

## Trust model: registered builders, anonymous users

- **Builders are registered, but not known personally.** They sign up
  themselves, which means a verified contact address, accepting the app operator
  agreement, and proving control of the app's origin with a file under
  `/.well-known/`. New apps start with a small pool that grows with age and
  normal use, so a throwaway app is worth little.
- **Users are the public.** Anyone who opens such an app can create an account,
  anonymously by design. You will never know who they are.

So **registration gates apps, not users**. The awkward part is that **a PWA
holds no secrets**: anything embedded in a client-side app is public the moment
it ships, so no app can authenticate its users to the server in a way a
stranger couldn't replay. That is a constraint to design around, not a flaw to
fix, and the answer is to make the **app the unit of accountability**:

- Each app has a **pool** — total bytes, total accounts, account-creation
  rate. Users draw from their app's pool, so an abused or unexpectedly viral
  app has a blast radius of one pool and the operator has one conversation
  with one builder.
- Every account records **which app registered it, and when**, so an abuse
  report resolves to an app and an app resolves to a named developer.
- Each app has a **kill switch**: freeze registrations, freeze writes, or
  freeze the whole namespace, independently of other apps.

Anyone may run their own krptk under the [server's licence](#licences). The hosted
service is what the operator charges for.

## What remains

- **A determined user can still store illegal material — encrypted.** Then the
  operator holds ciphertext, which is the position of every E2E service.
  You hold no key to it; that does not mean the bytes are innocent.
- **You cannot inspect, and that is the point.** Holding no keys means you
  cannot proactively moderate — and cannot be expected to. What matters is
  that you can still *act*: freeze or purge an account or a record on notice,
  without reading anything.
- **The takedown path is therefore a design feature**, not paperwork: an abuse
  contact, an admin flow to freeze and purge, and an append-only audit log of
  those actions. Being unable to read content generally doesn't undermine the
  conduit position; being unable to *act* would.
- **Sharing changes the analysis.** The moment user-to-user sharing lands the
  service begins to *distribute* rather than merely store, which is a
  different legal question. Sharing stays off by default, enabled per app, and
  that milestone gets its own review.

---

# Objective 3: a path to charging

Nothing here needs to be built for v1. Two things need to be *true* in v1, or
introducing a paid tier later means guessing at history and migrating policy
scattered through the codebase.

## Limits, and who can lift them

krptk is for apps that keep **personal data for one person**. Apps whose users
share data with each other are out of scope until sharing exists.

The free tier of the hosted service allows **two active devices per account** and
**50 active users per app**, plus a storage cap that text-based apps hardly ever
reach. The device limit can be lifted by either party: the user for their own
account in that app, or the builder for all their users. A builder can switch user
payments off for their app. If a builder gives up an app, its users can keep their
sync by paying themselves.

All limits live in configuration, never in code. Without the two-device limit there
is still an abuse cap of about ten active devices.

An **active user** is an account with at least one successful sync in the calendar
month. Because anonymous sign-ups can inflate that number, exceeding a plan is
never billed automatically: the builder is notified, and after a grace period
*new* accounts are refused. Existing users are never cut off for it.

### Rules for the device limit

The limit must never stand between users and their own data.

- Only `device` slots count. `phrase` and `passkey` slots never do, and the SDK
  always offers them, paid or not.
- A device counts while it has logged in within the last 30 days. After that it
  no longer occupies a place. Reinstalled apps leave dead devices behind, and a
  browser and an installed app on the same phone can count as two.
- A new device can **always** take the place of an existing one, free of charge.
  The replaced device is *parked*: it gets no tokens, but keeps its local data
  and unsynced edits. A parked device can return after seven days, or at once if
  a place is free, so two places cannot serve three devices in turns.
- Parking is not removal. It leaves the master key alone. A lost or stolen device
  has to be [removed](#life-cycle), and the SDK must make that difference clear.
- The server enforces the limit when it issues a token and answers
  `device-limit` with the list of active devices. The SDK shows the choices:
  replace a device, or lift the limit.

## Entitlements, not customers

The server stores entitlements. It does not store customers.

```
entitlement: (subject, limits, expires_at, source_ref)
  limits      = any of bytes, records, devices, active accounts
  subject     = accountId | appId
  source_ref  = opaque payment-provider reference — no name, no email, no address
```

All identity, invoicing, VAT, dunning, receipts, SCA and chargebacks live at
the payment provider, which already solves them and is already a processor for
that data. krptk never sees a card, a name or an address. Its only job is: on
a provider webhook, set or extend an entitlement; when one lapses, fall back
to the free tier. A user reaches the provider's hosted portal through
`POST /v1/account/billing-session`, authorized by a signature from their
device's login key — so even the "manage my subscription" path needs no stored
identifier.

The boring-snapshot property therefore survives paid accounts: a leaked
database yields opaque account ids and byte counts, not customers.

**Be honest about what this does and doesn't hide.** A payment is a link
between a person and an `accountId`. It exists — at the provider, not in krptk.
The transparency note must say that plainly rather than claiming the operator
knows nothing about anyone once money changes hands.

**End-user payment is per app**, because accounts are. One upgrade covering all
krptk apps would let the operator link a person's accounts, unless it uses
anonymous vouchers. That is an [open question](#open-questions).

**Payment is never authentication and never key recovery.** This is the same
rule that governed email enrollment, generalized. A paying customer who loses
every unlock slot has lost their data and must cancel at the provider;
there is no path from a payment relationship to a decryption key. Any such
path would be an authentication backdoor with a receipt attached.

## What must be true in v1

**Usage metering, because it cannot be reconstructed.** Billing on active users
means counting them from the start. So v1 samples usage on a schedule and keeps a
rolled-up history for around 13 months:

- per app: **active accounts per month**, new accounts, daily peak and mean bytes
- per account: bytes, record count, request count, **number of active devices**

It is metadata only, and cheap. For the device rules the server also keeps the
last login day (not the time) per device slot.

**Quota as a computed entitlement, never a constant.**

```
effective(limit, account) = free_tier(limit)
                          + Σ active entitlements(account)
                          + allocation from the app's plan
                          + operator override

limit ∈ { bytes, records, active devices }       # per account
      ∪ { bytes, active accounts, creation rate } # per app
```

If v1 hardcodes tier numbers, every later tier is a migration of policy
through the codebase. This is a data-model decision, so it is in the
[freeze table](#what-must-be-right-now).

**A stated lapse behavior, because there is no way to warn anyone.** When payment
ends, the free limits apply again. **Nothing is deleted**:

- Devices above the limit are parked; the two used most recently stay active.
- Above the storage limit the account is **read-only**: writes are refused, reads
  and export keep working, and an in-app notice explains it.
- When a builder's plan ends, their app gets a grace period first. After that the
  free limits apply to the app, and its users can upgrade their own accounts.

**Nothing in the crypto format changes.** Checkout links and webhooks touch no
record header, no key name, no chunk layout. That is exactly why billing can
be deferred safely — as long as metering and entitlements exist.

## Service terms

The service is offered **as is**. The terms say what that means in plain words:

> Best effort, no guaranteed availability. Your app keeps working on your device
> if krptk is down. You can export your data at any time. If we shut the service
> down, we give at least six months' notice in the app.

The design does not call storage "permanent" anywhere users can read it. The
operator's promise is limited to: no deletion for non-payment, no deletion
without notice.

**Support is a paid product for builders, not part of the service.**

| Who | Gets |
|---|---|
| End users | No support, not even paid. Nobody can restore a lost phrase, and questions about an app belong to its builder |
| Builders without a contract | Documentation, the AI guide, public issue tracker, no promised response |
| Builders with a support contract | Response times and direct contact |

**What "as is" does not cover**, and what therefore needs a working process from
the first paying customer: cancellations, refunds and wrong charges (mostly
through the payment provider), abuse reports, data protection requests, and
notifying builders of security incidents. Swiss law does not allow excluding
liability for intent or gross negligence, and consumers may have mandatory rights
on top, for example in the EU. The legal review has to confirm the wording.

## What payment replaces

A paid tier is stronger Sybil resistance than proof of work, an earned-quota
curve and email verification put together: an abuser who must pay for space is
a customer. So the free tier stays deliberately small, and the abuse controls
below become tuning rather than load-bearing defense. This is what justifies
demoting email enrollment out of the design entirely.

## Abuse protection, in the meantime

Layered, cheapest first, and mostly structural:

1. **No public reads of records.** Nothing can be linked to or served anonymously, so
   "free file host" abuse is impossible rather than forbidden.
2. **App gating.** Builders register `appId`s and prove control of the origin;
   unknown app or wrong origin is rejected. An origin check is not a boundary against non-browser
   clients, but it stops drive-by use by strangers' apps.
3. **Registration is open but expensive** — proof of work (a few seconds of
   client CPU, invisible in onboarding, unpleasant at scale), per-IP and
   per-app creation rate limits with the app's pool as the hard ceiling, and a
   **small free tier** that grows modestly with age and genuine use. Optional
   developer-signed registration for apps that do have a backend.
4. **Hard quotas per account and per app**: bytes, record count, requests/day
   (token bucket). Ciphertext size is trivially accountable. `413`/`429` with
   clear errors the SDK surfaces.
5. **Size and rate caps**: max blob size, max keys per app, bounded request
   bodies, global connection limits.
6. **A global storage ceiling** with alerting well before the volume fills,
   since with anonymous signup total exposure is accounts × quota.
7. **Operator tools, not surveillance**: usage dashboards, top accounts and
   apps, freeze and purge, abuse contact and takedown flow — metadata-only,
   audit-logged.

**Expiry.** Anonymous signup produces junk: accounts created by a curious
visitor who never stored anything. So **empty accounts** (registered, never
stored a record) expire after ~30 days — no data is lost by definition, and
this absorbs most of the noise. **Accounts with data do not expire**: with no
address on file there is no way to warn anyone, and a policy you cannot
announce is not a policy you should have. Accounts whose payment lapses are kept,
as above.

---

# Implementation

The server, CLI, admin UI and native client are Rust. Note what the WebCrypto
decision implies: **the server performs no content crypto at all**. It
verifies Ed25519 login signatures and otherwise moves opaque bytes. So the
crypto format is a *spec*, not a shared implementation, with two
implementations — WebCrypto in the browser, RustCrypto natively — held
together by cross-implementation test vectors in CI. A deliberate, contained
duplication: a few hundred lines of well-tested primitives against a written
format.

```
krptk/                        # cargo workspace
  crates/
    krptk-format/  # wire + crypto format: derivation labels, header layout,
                   #   chunking rules, CAS/sync types, test vectors
    krptk-crypto/  # native impl of the format (aes-gcm, hkdf, ed25519-dalek)
    krptk-server/  # axum service: API + embedded admin UI + subcommands
    krptk-client/  # native client (CLI, tests, Tauri) over format + crypto
  sdk/             # @krptk/client — TS, WebCrypto, IndexedDB, sync engine
```

WASM is optional rather than load-bearing (a small Ed25519 fallback for older
browsers), which keeps the SDK to a few tens of KB.

**Server shape**: axum + tokio + tower, with rate limits and body limits as
tower layers. SQLite via sqlx in WAL mode for all metadata — accounts, app
registry and pools, entitlements, usage history, versions, cursors, audit log.
Blobs ≤ ~64 KB inline; larger ones as files in a content-addressed directory
(BLAKE3 names double as checksums). Database and blob directory **must share
one volume** so snapshots are atomic across both. One binary with subcommands
(`serve`, `admin …`, `backup`/`restore`, `scrub`, `quiesce`), static musl
build, `FROM scratch` image. Deployment, durability and backup detail in
[DEPLOYMENT.md](DEPLOYMENT.md).

## Licences

| Part | Licence | Why |
|---|---|---|
| Server, admin UI, operator CLI (`krptk-server`) | AGPL-3.0 | Whoever offers a modified server must publish the changes. Users can see what runs, and could carry on if the operator stops |
| SDK, format specification, `krptk-format`, `krptk-crypto`, `krptk-client`, AI guide | MIT or Apache-2.0 | They become part of other people's apps. Under the AGPL, builders would probably have to publish their own apps under it, and many would not use krptk |

Consequences:

- Self-hosters can set any limits they like, so limits are configuration of the
  hosted service and no attempt is made to protect them in code.
- Each directory carries its own licence file from the first line of code.

## What must be right now

The distinction that matters is **format versus code**. Anything touching the
wire format, crypto format, key names, or the server's data model is specified
in full now, even where it isn't implemented — retrofitting these means
migrating users' encrypted data, the one migration a zero-knowledge store
handles badly, because the server cannot rewrite anything on the users'
behalf. Every client would have to re-upload everything it owns from a device
that still has the keys. Anything additive in code — another adapter, another
admin screen — can wait, because adding it later costs the same.

| Decision | Why it can't be retrofitted |
|---|---|
| One account, master key and origin per app | Splitting a shared identity later means new keys and a re-upload for everyone |
| Random master key with typed, public-key unlock slots | If the phrase *is* the key, it can never be replaced or revoked |
| When and by which slot a slot was added | Rank and probation depend on it, and it cannot be reconstructed |
| Key generation in every wrap and meta block | Without it, a record cannot say which master key it needs, and rotation is impossible |
| Account id independent of any key | An id derived from a key pins that key forever |
| Wrapped random content keys | Sharing and key rotation are impossible if content keys derive from a fixed key |
| Record header: format version + algorithm ids | Without a version byte, nothing else can ever change |
| Key ids: keyed hash of the whole name, stable name key | Names are chosen at write time; changing the scheme renames every record |
| Client-chosen record version, authenticated | Existing records could not be given one without re-encryption |
| Length field for padding | Decides whether padding can be introduced at all |
| Chunking layout and chunk index as nonce | Determines whether range reads and the cache adapter are possible at all |
| Change feed returning key id + version + size + encrypted meta | The client's index and authenticated deletions are built from this; adding fields is fine, changing semantics is not |
| Tombstones, store epoch and cursor semantics | Convergence rules can't change under live clients |
| **Usage metering and its retention, including active accounts and devices** | None of it can be reconstructed after the fact; a paid tier needs history that starts before the tier does |
| **Quota as a computed entitlement** | Hardcoded tiers scatter policy through the code and make every later tier a migration |
| One volume holding database + blobs | A snapshot-atomicity requirement, not a preference |

The cache adapter and user-to-user sharing are *late implementation items but
early format items* — in the format from day one precisely so they can be
added later without a migration. Billing is the same shape: late code, early
data model.

The reason not to implement everything before shipping is not caution about
scope — a design like this is validated by one real PWA running on it.
Adapters built before an app needs them are guesses, and the change feed's
ergonomics only become clear once a second device syncs.

- **Milestone 1 — format frozen, thin vertical slice.** `krptk-format` and
  `krptk-crypto` complete with test vectors, including slots and rotation;
  server with register / auth / slots / KV / CAS / batch, store epoch, per-app
  pools, entitlement-computed quota, usage metering including active accounts
  and devices, the two-device limit with parking and replacement, PoW
  registration, and the cleartext guard (format check, entropy check, opaque
  key ids, no-render response headers); `krptk admin` CLI; SDK with WebCrypto
  key handling, `device`, `passkey` and `phrase` slots with the removal rules
  and waiting periods, outbox, and the `localStorage` + `idb-keyval` adapters;
  Helm chart and scratch image. One of your PWAs runs on it for real, on an
  origin of its own. Encryption speed is measured on real phones. Licence
  files are in place.
- **Milestone 2 — operable and pleasant.** Change feed + SSE, chunking, device
  list and removal, service-worker background sync, Dexie adapter,
  recovery-phrase and sync-status UI kit, management UI including the abuse
  workflow (notice intake, freeze, purge, audit) and usage/entitlement
  screens, `quiesce` and scheduled scrub, snapshot/restore runbook, logical
  backup/restore, transparency note, service terms. Self-service sign-up for
  builders with origin check, and the AI integration guide.
- **Milestone 3 — billing, and what the format anticipates.** Payment provider
  integration (checkout, webhooks, entitlements, billing portal sessions,
  lapse behavior) for builder plans and user upgrades, app operator
  agreements; signed account summary for servers run by third parties; cache
  adapter with local index; user-to-user sharing by rewrapping content keys
  (off by default, per app, with its own liability review since it turns
  storage into distribution); QR device linking; OPFS file sync; TOTP for
  operators; and only if a real install demands it, the Postgres + S3
  multi-replica backend.

Pulling a milestone-3 item forward is work, not redesign. That is the point of
freezing the format first.

## Prior art

| Project | Why it doesn't quite fit |
|---|---|
| remoteStorage protocol | Right spirit (user-chosen storage, per-app scopes) but no E2E encryption in the protocol, aging ecosystem. Worth stealing its `appId`-scoping ideas. |
| PouchDB/CouchDB | Great sync, but a per-user-DB Couch is heavy to operate and E2E must be bolted on. |
| Etebase | Closest in crypto design (E2E, self-hosted) — validate against it; development has been quiet. |
| PocketBase / Supabase / Appwrite | Self-hostable app backends, but server-side data models per app and no E2E; you'd run one *per app*. |
| Solid pods | Interesting, but a much larger spec surface than needed. |
| Dexie Cloud | Closest to the syncer positioning, but hosted, commercial, and without E2E; self-hosting isn't the model. |

The niche: **one tiny zero-knowledge server that transparently backs up and
syncs the browser storage any number of otherwise-serverless PWAs already
use** — and can bill for it.

---

## Open questions

Ordered by how much they block. The earlier "host the public or ship each
friend an instance?" question is closed: the operator hosts, and the AGPL lets
others do the same.

1. **Legal review, once, before strangers' data lands.** The users are the
   general public, and the operator intends to take money from builders and consumers. The cleartext
   guard, the takedown flow, the app operator agreement and the
   transparency note are the design's answer to exposure, but the specifics
   want a lawyer: Swiss hosting-provider duties, expected retention, what an
   abuse contact must look like, and above all **whether the developer or the
   operator is the controller** in each billing arrangement (see
   [who is responsible for what](#who-is-responsible-for-what)). Blocks
   milestone 1 shipping publicly, not milestone 1.
2. **Free limits.** Are two devices, 50 active users and the storage cap right for
   real apps? Only the free limits block milestone 1.
3. **One upgrade for all apps?** Per-app upgrades are simple and keep accounts
   unlinkable, but someone using five krptk apps would pay five times. Anonymous
   vouchers could solve that; are they worth the effort?
4. **Passkey coverage.** The [first tests](#passkeys-first-phrase-as-backup)
   succeeded on Apple devices. Still untested: **Android**, moving between Apple and
   Android, Windows, older phones, other password managers, and apps installed to
   the home screen. If Android fails, the phrase comes first there. The format is
   the same either way.
5. **Which adapters first**, and does any app need the cache adapter early?
   Depends on what your existing PWAs actually use — worth listing them before
   milestone 1. The format supports the cache adapter either way.
6. **Sharing UX.** The format supports rewrapping a content key to a
   recipient's X25519 key, but how one user names another without the server
   holding an address book is unsolved. Worth deciding before it is built.
7. **CRDT in the box?** Should the SDK bundle Yjs helpers or stay
   merge-agnostic and document the pattern?
8. **Storage class and admin exposure.** Which block-backed RWO class does the
   cluster have, and is `port-forward` to a ClusterIP Service enough for the
   admin UI or does it need its own Ingress with a login (→ TOTP earlier)?
   See [DEPLOYMENT.md](DEPLOYMENT.md).
