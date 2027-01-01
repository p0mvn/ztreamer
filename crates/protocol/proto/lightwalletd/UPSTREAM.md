# lightwalletd Protocol Provenance

The vendored `compact_formats.proto` and `service.proto` files in this
directory are pinned to the upstream content below, with trailing whitespace
normalized for the repository hygiene gate:

- Repository: `https://github.com/zcashlabs/lightwallet-protocol`
- Commit: `7c60dce620941a50d06acad97a363cb7892809ef` (PR #6 on `main` / `v0.7.0`)
- Source paths:
  - `walletrpc/compact_formats.proto`
  - `walletrpc/service.proto`
- Verified on: 2026-12-31

The server reports the wire version `v0.7.0` until `lightwallet-protocol` tags
the direct JoinSplit PR #6 changes.

Local deviations:

- `compact_formats.proto`: `CompactOrchardAction` has one ztreamer field,
  `ephemeralKeyShifted = 5`. Only builds with the `epk-shift` feature fill it, and other
  builds leave it empty, so their encoded bytes match upstream.
- `service.proto`: none.

The diff below reports this local addition on `compact_formats.proto`. Remove it from the
diff output before you compare the remainder with upstream; `service.proto` should produce
an empty diff.

Use the adjacent `COMMIT` file as the machine-readable source of this pin when
deciding whether a future upstream protocol change is an intentional Zinder
compatibility update or unreviewed drift.

Verification:

```bash
diff -u \
  <(perl -pe 's/[ \t]+$//' crates/protocol/proto/lightwalletd/compact_formats.proto) \
  <(curl -fsSL https://raw.githubusercontent.com/zcashlabs/lightwallet-protocol/7c60dce620941a50d06acad97a363cb7892809ef/walletrpc/compact_formats.proto | perl -pe 's/[ \t]+$//')

diff -u \
  <(perl -pe 's/[ \t]+$//' crates/protocol/proto/lightwalletd/service.proto) \
  <(curl -fsSL https://raw.githubusercontent.com/zcashlabs/lightwallet-protocol/7c60dce620941a50d06acad97a363cb7892809ef/walletrpc/service.proto | perl -pe 's/[ \t]+$//')
```
