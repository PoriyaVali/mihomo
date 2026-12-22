# AI work log and handoff

## Active handoff - 2026-12-22 - Claude - adaptive Mirage: silence, alerts, WebSocket; NOT RELEASED

Objective: the owner asked for work on the cores themselves, not on the app.
Branch claude/zealous-bell-5p6dzk, from doctormobile a9576f56. Not merged, not
tagged, no build published. hiddify-sing-box carries the same change on its
branch of the same name.

Defects, each reproduced with the shipped build before it was changed:
- A shape met with silence was never left. The silence limit was five seconds,
  which is also all a dial gets (C.DefaultTCPTimeout), so the dial gave up first
  and that counts for nothing: 7 of 7 pages failed in 37 s.
- A TLS alert counted as an answer. A server (or a box in front of it) that
  refuses a cut hello was logged as "gets through" and never left: 0 of 6 pages.
- Nodes over WebSocket and HTTPUpgrade, HTTP and SOCKS5 proxies over TLS and
  MASQUE over HTTP/2 make their own TLS handshake, which did not go through
  Mirage at all: the server name went out whole. This includes most nodes
  behind a CDN.
- A URL test failed for one reset hello, where the tunnel repeats the dial.

Files:
- component/mirage/auto.go: the silence limit is three seconds; only a
  handshake record (or a warning alert) is an answer; what a server that
  answered with an alert settles on is not where others start; an answer that
  comes after the limit takes the verdict back.
- component/mirage/dial.go (new), probe.go: a dial whose hello is met with
  silence makes ONE more connection beside the first, in the next shape.
- adapter/adapter.go: every node's TCP dial goes through it; a URL test dials
  once more after a dropped hello. UDP is left alone.
- component/proxydialer/proxydialer.go: so does the dial of a multiplexer, which
  holds a lock that a second run of the dial around it would wait for.
- transport/vmess/websocket.go, adapter/outbound/{http,socks5,masque}.go:
  their handshakes go through Mirage.
- component/mirage/{auto,dial}_test.go, listener/inbound/mirage_test.go.

Decision: one extra connection for a dial and never more. Six fragmented attempts
in a row made MCI refuse every connection for most of a minute (mirage README).
ShadowTLS, RESTLS, JLS, TLSMirror and Sudoku are left as they are: their servers
read the first record themselves.

Validation that ran (Linux amd64, Go 1.27): go test ./... with with_gvisor, 67
packages ok; all 108 tests of listener/inbound ok; component/mirage and the new
inbound tests also with -race. In a local lab with a censor in front of a Trojan
server (first page): 5-byte first record in silence 3.0 s (before: never), reset
0.3 s, every cut hello reset 0.3 s, every cut hello refused by an alert 0.55 s
(before: never), every cut hello in silence 29.5 s (before: never).
NOT validated: any phone, any real network in Iran, the CGO Android build.

Risk: nodes over WebSocket now send a cut ClientHello by default. A CDN that
refuses one costs its first connection and is then left alone ("off").

## Active handoff - 2026-10-30 - Codex - v1.19.32-dm5 RELEASED AND VERIFIED

Released https://github.com/PoriyaVali/mihomo/releases/tag/v1.19.32-dm5
at 2026-10-30 15:55:43 UTC. Tag resolves to the built commit
c862b6f97ad43b796e1ee190e3329834ff1c9d13. Run 41084496246 passed all ten
platform builds and publication. The release is public, stable and latest.
All 11 nonempty assets are present: ten binaries and SHA256SUMS. Published
notes match docs/releases/v1.19.32-dm5.md exactly. Every checksum matches the
corresponding GitHub asset SHA256 digest; checksum-file digest also verified.

Owner explicitly requested no repeated tests. NONE were run. Existing earlier
Android/managed-server checks were inspected as prior evidence. YAML parsing,
matrix/dependency review and git diff --check passed; actual release builds
passed. actionlint was unavailable and was not run. No runtime/device validation
is claimed for this release session.

Exact authored files: .github/workflows/release-dm.yml,
docs/releases/v1.19.32-dm5.md and AI_HANDOFF.md. The first two and initial handoff
were committed/pushed as Codex c862b6f9; this final handoff is a documentation
update after the release and does not change the tag or binaries. Product
implementation remains credited to Claude's merged commits, PRs 6/7/8.
Older handoff snapshots below describe their state at the time.

Read-only receipt: C:/Users/dr mobile/hiddify-app/.dart_tool/core-release-20261030/
v1.19.32-dm5-publication-receipt.json. Companion V2bX v1.11.0 is also public
with PR23 and 44 verified assets; its Docker publication is being monitored.
No Doctor Mobile app build/release or server/panel deployment was performed.

## Active handoff - 2026-10-30 - Codex - v1.19.32-dm5 preparation; NO repeated tests

RELEASED:41084496246SUCCESS(all10builds+publish), PUBLICv1.19.32-dm5 at
2026-10-30T15:55:43Z;11assets(10binaries+SHA256SUMS). Tests NOT rerun.
Final tag/notes/checksum receipt still pending. This update is UNCOMMITTED.

COMMITTED/PUSHEDc862b6f97ad43b796e1ee190e3329834ff1c9d13, Codex authorship,
normal non-force push. Release41084496246 queued at sameSHA; no test steps.
Hosted build/publication PENDING. This receipt itself is UNCOMMITTED.

Owner explicitly authorizes publishing all completed Mihomo/V2bX changes with
new versions without rerunning tests. Fresh isolated clean clone at56a788a3,
doctormobile, latestv1.19.32-dm4; all open PRs queried (none). PRs6/7/8 already
merged, implementation authored by Claude. Existing Android run41082113085 and
managed-server run41080512115 are successful; these were inspected, not rerun.

Codex release-only edits, UNCOMMITTED / NOT RELEASED:
- .github/workflows/release-dm.yml: dispatch tag/notes, same10target binaries
  andwith_gvisor/version flags, Go1.25, NDKr28for2CGOAndroid targets; no tests.
  Every build must succeed before SHA256SUMS and draft creation/upload/publish.
  GITHUB_TOKEN publication avoids tag-triggered duplicate tests/builds.
- docs/releases/v1.19.32-dm5.md: HTTP auth, liveMieru/ShadowQUIC membership,
  uniqueMieruUDPsource, managedSudoku/Snell and source address fixes.
- AI_HANDOFF.md: this entry; shared Hiddify handoff also updated.

YAML parsing, ten-target matrix and publication dependency checks PASS;
git diff --check PASS. actionlint is not installed (tool lookup returned1),
so no actionlint result claimed. Actual10builds/assets PENDING. No tests run.
No app update/server deployment; existing mihomo-fork and Hiddify work preserved.
CompanionV2bXPR23 merged forv1.11.0; its prior fullstack report has2MDNS
environment-address-clash failures (371/373), not freshly validated here.
