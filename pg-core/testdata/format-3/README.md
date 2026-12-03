Golden container format 3 vectors (#341). `pg-core/tests/wire_format.rs`
opens every one of them with this tree on each
`cargo test -p pg-core --features test,rust,stream`, so once a release reads
format 3, the stored-artifacts guarantee in `COMPATIBILITY.md` has something
to hold it to.

They were sealed by `pg-core/examples/seal-samples` (the `format3-*` cases of
the wire-compat sample set, without the prefix) when format 3 had no other
writer, together with the verifying key and Alice's user secret key needed to
open them. The sealed plaintexts sit next to them as `.plain` files.

| file | mode | what it pins |
| --- | --- | --- |
| `mem.bin` | memory | preamble, suite, header layout, and the binding: header signature over preamble ‖ header, AEAD data over preamble ‖ header ‖ header-signature block, message signature over all of that and the message |
| `mem-privsig.bin` | memory | the same, with the payload signed under an encrypted private policy |
| `stream.bin` | stream | the streaming container, one segment |
| `stream-privsig.bin` | stream | the private signature in the payload trailer |
| `stream-multi-segment.bin` | stream | two segments, each authenticating the whole prefix as associated data |
| `mem-extension.bin`, `stream-extension.bin` | both | an unknown non-critical extension (`0x7fff`): a reader ignores it and opens the container |
| `mem-critical-extension.bin`, `stream-critical-extension.bin` | both | an unknown critical extension (`0xffff`): a reader refuses the container |

The extension cases depend on no reader knowing `0x7fff` or `0xffff`, so
pg-core must never allocate either identifier.

Do not regenerate these. The sample set is resealed from the tree on every
run and moves with it; these are what a reader has to keep opening whatever
the writer does next. A deliberate format change adds a new directory and
leaves this one as it is. `../wire-format-v3/` is the format-2 set, named
after the deprecated `VERSION_V3` alias for format 2.
