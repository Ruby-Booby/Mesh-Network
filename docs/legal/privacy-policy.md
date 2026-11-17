# Proposed Privacy Policy

DRAFT — REQUIRES REVIEW BY QUALIFIED LEGAL COUNSEL BEFORE PUBLIC RELEASE.

Controller/operator identity, privacy contact, collection purpose, intended markets and effective version require counsel approval. No public policy is in force through this file.

## Current local implementation

The current app generates keys locally and keeps identity seeds, signed names, contacts, block flags, drafts and settings in a passphrase-encrypted SQLite vault. It does not require email, phone or GPS. No messaging network, developer collection, analytics, geolocation call, consent database or archive exists. Public contact cards are shared manually by users. Ciphertext sizes/file activity remain visible locally; unlocked memory and screens contain plaintext. No password reset exists.

Local draft retention is selectable: 1 hour, 1 day, 7 days or 30 days. Expiration is logical, with checks while unlocked and before displaying data after unlock. Backups/SSD remnants may retain encrypted copies; contact records persist until removal. OS/WebView/clipboard behavior requires separate review.

Separate experimental Rust libraries, not enabled in the desktop, support explicitly selected Direct-mode QUIC and two-member MLS sessions. Direct participants see peer IP/network metadata. An optional encrypted local vault stores member/conversation identifiers, retained text, pending ciphertext and delivery records. New records do not persist MLS ratchets; opening requires fresh authenticated session establishment, and older saved ratchets are validated solely for migration and removed. Text follows selected retention; pending work and delivery records follow the retention policy's bounded 24-hour rules and up-to-five-minute clock-skew allowance for received IDs. Unavailable deleted text cannot be silently recreated for recovery. This is the participant's private-message storage, not privileged developer collection. No public network enrollment/API, volunteer mailbox or developer archive exists. Restored backups may lose receipt/history records or undo deletion. These development functions require further security and legal review before public use.

The experimental coordinator confirms encrypted sessions, processes delivery acknowledgments and manages the same local records described above. It adds no developer collection, public API or background service. Its standalone diagnostic uses only disposable synthetic loopback data, requires an explicit Direct-mode flag and is not a real-account client. These features are not connected to the desktop.

The experimental repair API can produce a signed, expiring invitation containing two public identity IDs, a logical conversation ID, a random invitation ID and times. Sharing it can reveal their association; it contains no content or decryption keys. The library does not automatically publish, queue or save invitations. After explicit host-authorized empty-vault creation, a minimal encrypted history-gap timestamp remains for the conversation's lifetime. This does not recover lost messages or establish a legally sufficient consent record. No repair UI or developer privilege is added.

The experimental discovery library accepts manually exchanged signed location records containing identity IDs, IP addresses/ports, public TLS/MLS material, sequences and times. Sharing these records reveals an identity/address association. They are not automatically published. Callers may use a memory directory or an owner-bound passphrase-encrypted cache that also saves blocks, sequence watermarks, successful addresses and the local publisher counter. Expiry checks on access/reopen clear expired usable records and address health; minimal identity/sequence/block information remains until explicit forgetting or cache removal. The counter persists for the cache lifetime. Locked/offline caches are not purged until reopened. Older backups and shared copies may survive deletion or restore older state. A trusted local caller must approve exact destinations before Direct-mode dialing, including after restart. No anonymous discovery, geolocation or developer collection is supplied by this mechanism.

## Required future disclosures before enabling networking

Ordinary groups may permit the network developer to receive and decrypt eligible text. Default-ON access is allowed only under a current legally reviewed jurisdiction policy and satisfied consent conditions. Unknown, unreliable, unsupported or expired policies and missing consent mean access OFF. Access is distinct from saving: actual archiving requires active enrolled Developer Mode and manually enabled Collection Mode, effective group authorization and applicable consent/policy requirements.

Collection may be intermittent without another notice at each activation. Authorized received group text may be stored and reviewed only for the specifically disclosed purpose, which is not yet defined. No training, resale, profiling or advertising purpose is authorized by this draft. Developer archives must exclude DMs, private groups, Global/Discovery content, images/video/audio, file attachments, arbitrary binary payloads, unauthorized messages and encrypted relay transit.

Collection is laptop-local, encrypted, quota-bounded and live-only. Disabled or offline collection must create no queue, backfill or delegated collection. The proposed archive default is 24 hours for review; no archive currently implements it. Longer retention, exceptions, deletion workflows and cross-border access need approval. Diagnostics cannot serve as a second content archive.

Participating relays would process hop-level network metadata; peer mailboxes would store ciphertext. Public/Discovery recipients may independently retain received content. IP estimates are not definitive jurisdiction evidence and must not disclose precise location to the developer. No precise geolocation is required.

Authorized group administrators and participants must have applicable withdrawal controls. OFF/private transitions revoke future collector access and rekey before showing exclusion. Previously collected copies are not recalled automatically; applicable rights/deletion requests need an effective process. Later ON access requires consent and a new epoch, never access to earlier epochs. Policy expiry must remove developer access while preserving ordinary communication.

Minimal consent records would include identity, decision, relevant group, policy version, time, uncertain jurisdiction information and withdrawal history. Access controls and a reviewed retention schedule are required. Stored acceptance is not proof of legal validity.

Counsel must specify applicable rights, complaint contacts, identity verification for requests, response periods, minors' protections, lawful bases, transfers, incident notices and retention exceptions before release. No blanket denial of deletion rights or promise to erase third-party copies is made.
