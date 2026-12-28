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
- `service.proto`: none.

The diff below reports these local additions on `compact_formats.proto`. Remove them from the
diff output before you compare the remainder with upstream; `service.proto` should produce
an empty diff.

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
