# Normal and Developer editions

Exploratory architecture for a personal hobby project built for fun and learning. These proposed editions are design exercises, not offered products or an active collection service. See [project context](../README.md).

Status: required architecture, not two completed distributions. The unified master specification supersedes the earlier own-messages-only monitor design. Current Phase 1 code has no collection capability.

## Normal Edition

The ordinary human/agent client must contain no privileged collector module, archive, enrollment credentials or developer decryption bypass. Group clients must eventually support explicit, cryptographically enforced authorization of group-specific collector recipients; this protocol behavior is not itself a privileged collection module.

## Developer Edition

Separate build configuration, application identifier, data directory and distributable. Normal functionality plus diagnostics and an enrolled-laptop-only collection module. No universal credentials or master decryption key. Developer identity must be enrolled through a protected local authorization process, never hardcoded.

Developer access and actual archiving are separate permissions. Collection defaults OFF and requires all four: active enrolled Developer Mode, manually enabled Collection Mode, effective group authorization, and satisfied current jurisdiction/consent policy. Unknown, expired, unsupported or unreviewed jurisdiction policy means developer access OFF. No attorney-approved policy currently exists in this repository.

Only authorized ordinary-group text actually received while collection is active may enter the encrypted local archive, with minimal association/consent metadata. Exclude DMs, private groups, Global, Discovery, attachments, binary payloads, unauthorized traffic and relay transit. No offline collection delegate, collection queue, backfill or replay of periods when collection was disabled. Drop collection opportunities under load without delaying ordinary delivery. Diagnostics must not become an alternate content archive.

Collector authorization is group- and epoch-specific. Privacy changes require authenticated membership/key changes before a UI claims exclusion or authorization. An explicit refusal survives policy updates. Ordinary communication must survive policy expiry and permanent developer disconnection. Archive retention, authenticated exports and deletion require separate implementation and professional review.

## Release gates

Build Normal and Developer artifacts separately. Inspect dependency graphs, command registration, packaged assets and credentials to verify Normal isolation. Test unauthorized enrollment, collection scope, consent, policy expiry, revocation, no backfill, no offline delegation and no network dependency on the developer. The owner authorized public source visibility at `Ruby-Booby/Mesh-Network` on 2026-12-14; the proprietary license remains in place. This supersedes the earlier private-source requirement, not the gates for consumer artifacts or registry entries, which still require explicit approval. Neither a development/debug build nor a hidden runtime toggle counts as the required Developer Edition.

The current task proceeds with the unified specification's repository audit first. Its eighteen-stage order replaces the earlier ten-phase roadmap for future work; historical Phase 0/1 validation remains evidence for the existing local milestone only.
