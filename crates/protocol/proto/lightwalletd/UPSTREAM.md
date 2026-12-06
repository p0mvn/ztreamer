# lightwalletd Protocol Provenance

The vendored `compact_formats.proto` and `service.proto` files in this
directory are pinned to the upstream content below, with trailing whitespace
normalized for the repository hygiene gate:

- Repository: `https://github.com/zcash/lightwallet-protocol`
- Commit: `299805c19011a027d2c48c5e912dd05041f76156` (tag `v0.6.0`)
- Source paths:
  - `walletrpc/compact_formats.proto`
  - `walletrpc/service.proto`
- Verified on: 2026-11-13

Local deviations:

- `compact_formats.proto`: `CompactOrchardAction` has one ztreamer field,
  `ephemeralKeyShifted = 5`. Only builds with the `epk-shift` feature fill it, and other
  builds leave it empty, so their encoded bytes match upstream.
- `service.proto`: post-quantum transparent (Bonsai) address extensions add
  `LightdInfo.pqTransparentSupport = 19`, `PqOutputData`, and `GetAddressUtxosReply.pq = 7`,
  plus Revision 2 `tu` lookup-string notes on `TransparentAddressBlockFilter` and
  `GetAddressUtxosArg`. Backends without PQ indexing leave `pqTransparentSupport` false and
  `pq` unset, so legacy bytes match upstream.

The GetPqReceiverHistory extension returns receipts and spends on the chain ending at the requested block hash. A stream error invalidates every row already sent.

The diffs below report these local additions. Remove them from the diff output before you
compare the remainder with upstream.

Use the adjacent `COMMIT` file as the machine-readable source of this pin when
deciding whether a future upstream protocol change is an intentional Zinder
compatibility update or unreviewed drift.

Verification:

```bash
diff -u \
  <(perl -pe 's/[ \t]+$//' crates/protocol/proto/lightwalletd/compact_formats.proto) \
  <(curl -fsSL https://raw.githubusercontent.com/zcash/lightwallet-protocol/299805c19011a027d2c48c5e912dd05041f76156/walletrpc/compact_formats.proto | perl -pe 's/[ \t]+$//')

diff -u \
  <(perl -pe 's/[ \t]+$//' crates/protocol/proto/lightwalletd/service.proto) \
  <(curl -fsSL https://raw.githubusercontent.com/zcash/lightwallet-protocol/299805c19011a027d2c48c5e912dd05041f76156/walletrpc/service.proto | perl -pe 's/[ \t]+$//')
```
