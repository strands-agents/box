# Legacy connect history fixture

These four event records came from commit `9cadbdf2`, before a failed connect recorded a
`::response`. One connect opened and one definitely failed. The opened connect recorded a
`net:connect::response` with no `output`, and the failed connect recorded a `net:connect::error`.

The fixture preserves the captured record bytes. The compatibility test decodes and submits
those events into an isolated durable history, which assigns fresh timestamps. This keeps
finite-window checks valid on future runs without changing any captured event field.

The test installs the previous release's action schema in that history, then opens it through
Box. It checks that the captured response still counts, that neither captured outcome matches a
rule on `output.connected`, and that the captured `::error` does not count as a `::response`. It
then adds a new failed connect and reopens the mixed history.
