# lightwalletd Protocol Provenance

The vendored `compact_formats.proto` and `service.proto` files in this
directory are pinned to the upstream content below, with trailing whitespace
normalized for the repository hygiene gate:

- Repository: `https://github.com/zcashlabs/lightwallet-protocol`
- Commit: `8be776d0f048a8db6902cf95fb4a4a4894b1ad21` (tag `v0.7.0-pq.1`)
- Source paths:
  - `walletrpc/compact_formats.proto`
  - `walletrpc/service.proto`
- Verified on: 2026-12-09

The server reports the wire version `v0.7.0`. The message, field, enum and RPC
definitions match `zcash/lightwallet-protocol` at `f32801f231d57228546f4b237b5fdb10cbb7854b`
(`v0.7.0`), apart from the local extensions below. The two upstream revisions
differ in comments and whitespace.

Local deviations:

- `compact_formats.proto`: `CompactOrchardAction` has one ztreamer field,
  `ephemeralKeyShifted = 5`. Only builds with the `epk-shift` feature fill it, and other
  builds leave it empty, so their encoded bytes match upstream.
- `CompactTx.orchardSpendNullifiers = 12` contains the source nullifiers of Orchard
  key switches. Clients tracking Orchard spends must read this field alongside action
  nullifiers. It adds no commitments. Older clients skip this field. Reindex any
  experimental withdrawal blocks stored before this field was added.
- `CompactTx.ironwoodSpendNullifiers = 13` carries key-switch spends without a
  paired output. Read these alongside Ironwood actions when tracking spends.
  Only actions append commitments. Older clients miss unpaired spends.
- `CompactTx.ironwoodPayloadTails = 14` carries the last 32 bytes of each Ironwood JoinSplit
  payload, one for each Ironwood action. Only builds with the `ironwood-payload-tails` feature
  store them, and only a request that asks for them gets them.
- `service.proto`: `BlockRange.ironwoodPayloadTails = 4` and
  `GetMempoolTxRequest.ironwoodPayloadTails = 4` ask for the tails, and
  `LightdInfo.ironwoodPayloadTailsSupport = 21` says that the server has them.

The diffs below report these local additions. Remove them from the diff output before you compare
the remainder with upstream.

Use the adjacent `COMMIT` file as the machine-readable source of this pin when
deciding whether a future upstream protocol change is an intentional Zinder
compatibility update or unreviewed drift.

Verification:

```bash
diff -u \
  <(perl -pe 's/[ \t]+$//' crates/protocol/proto/lightwalletd/compact_formats.proto) \
  <(curl -fsSL https://raw.githubusercontent.com/zcashlabs/lightwallet-protocol/8be776d0f048a8db6902cf95fb4a4a4894b1ad21/walletrpc/compact_formats.proto | perl -pe 's/[ \t]+$//')

diff -u \
  <(perl -pe 's/[ \t]+$//' crates/protocol/proto/lightwalletd/service.proto) \
  <(curl -fsSL https://raw.githubusercontent.com/zcashlabs/lightwallet-protocol/8be776d0f048a8db6902cf95fb4a4a4894b1ad21/walletrpc/service.proto | perl -pe 's/[ \t]+$//')
```
