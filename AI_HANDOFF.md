# AI work log and handoff

## Active handoff - 2026-12-23 - Claude - groups leave a dead member, find a live one; NOT RELEASED

Objective: as in the entry below. Same branch claude/zealous-bell-5p6dzk, on top
of bc04ebc3. Not merged, not tagged, no build published. No group is renamed.

Defects, each reproduced with the app's shipped core (a9576f56 with the app's own
patches, the app's settings, 15 nodes, its AUTO group) before it was changed:
- A node that went silent kept its place until five dials had failed after five
  seconds each and a round of tests had ended: 16.6 s without a page, and 89.8 s
  for a node that still accepts dials but answers nothing.
- After an outage every member had failed its test, so AUTO refused each
  connection at once (empty-fallback: REJECT) until the next round: the first
  page came 60.3 s after a network was back that had been away for 40 s. After
  32 minutes without use it was 111 s, because results expire.
- In the first seconds after the start AUTO refused connections too.
- One lost UDP packet of a DNS query cost the whole five seconds of the lookup,
  for every connection that waited for the same name.
- common/queue read its length outside the lock (found by the race detector).

Files:
- adapter/provider/search.go (new), healthcheck.go, provider.go: while somebody
  asks for connections and no member passes a test, members are tried two at a
  time until one works. It slows down the longer it takes. A round of tests skips
  what was tested since it began.
- adapter/outboundgroup/doubt.go (new), groupbase.go, urltest.go, fallback.go,
  loadbalance.go: a dial that fails or takes 2 s, or a connection without a first
  answer for 3 s, has its member tested at once; if that test has to wait too,
  the group goes on without this member until the test has ended.
- adapter/outboundgroup/await.go (new): a dial waits up to 5 s for the first
  member that works instead of being refused.
- adapter/alive.go (new): SetAlive, what the last test says until the next ends.
- adapter/mirage.go (new), adapter.go, urltest_scheduler.go: the Mirage dial of
  the entry below moved out of Proxy.DialContext and Proxy.urlTest, because the
  app's transfer patch rewrites exactly those lines and no longer applied.
- dns/client.go: an unanswered UDP query is sent again after 1 s and after 3 s.
- common/queue/queue.go: the length is read under the lock.
- adapter/provider/search_test.go, adapter/outboundgroup/doubt_test.go,
  dns/client_test.go (new).

Decisions: a member is only left when another one works. The test decides, not
the connection, as it may be the site that does not answer. Never more than two
handshakes at a time in a search and each node rests 5 s to 1 min between tries:
some carriers answer a burst of handshakes by blocking the address for a minute.

For the app: its patches (mihomo-transfer-2.3.0, -android-2.2.9,
-url-phase-limit) apply unchanged. To use this branch both manifests need the new
baseCommit and version and these sourceFiles digests; all others stay:
- adapter/adapter.go
  87a994fe48860188cbae455ac200bf431ccae6d49b0593a0d8cccb7149229e40
- adapter/outboundgroup/urltest.go
  0d1a6aa31acab301d21f3935a0e60b3e5eb55d7043beeeec1f670efce0153005
- component/mirage/auto.go
  7b18fc9f0b49e320fe4075e4130578c4617398d4a4fc37f9c8d668ffc7d989b3
- component/mirage/auto_test.go
  c2e4b27c44ef16c671d57e19da6085cbbf640c81dc185b6048396fb38b4b733c
- component/mirage/probe.go
  30c8be9fba04c1dacb29a68b3d95921ef9d21db5341662d564829fe6ef4e3aba
- only Android: adapter/outboundgroup/fallback.go
  1f950f4e29eb6c88f4ee2fa5a9c3be6e9fe60e0c6f838048e5f888a5928aa32e
- only Android: adapter/outboundgroup/loadbalance.go
  69ecff1e51b59b71241d23160ff42ec568a325d41b751c094a5ec48835deb16a
With such manifests in a scratch copy, scripts/build_mihomo_transfer.py and
build_mihomo_transfer_android.py of the app (7680a6f5) ran through: windows/amd64,
arm64-v8a and armeabi-v7a (CGO, NDK r28c). The first answers -v under wine; the
other two were not started.

Validation that ran (Linux amd64, Go 1.25.14, with_gvisor): go test ./... ok; the
touched packages with -race on this branch and in both patched trees, no race;
the patched tree builds for windows/amd64, android/arm64 and linux/mipsle. 39
deliberate breakages of the new code are each caught by a test. In a local lab
(pages good/bad, longest time without a page; shipped -> new):
- start, all nodes good: 94/6 -> 100/0
- start, some nodes dead: 87/13, first page after 3.3 s -> 99/1, 0.3 s
- the node in use refuses: 239/1, 3.1 s -> 160/0, 0.3 s
- its dials hang: 174/66, 16.6 s -> 160/0, 4.3 s
- it accepts dials and says nothing: 240/358, 89.8 s -> 140/20, 5.0 s
- no network for 40 s: first page 60.3 s after it was back -> 0.7 s
- 32 min without use: 116/442, first page after 111 s -> 559/0, at once
NOT validated: any phone, Windows, a router, any real network in Iran.

Risks: one test more when a site is slow (at most one per member in 30 s). While
nothing works and the phone is in use, there are tests all the time, at most two
every 2 s, falling to two every 10 s. Upstream's data race on AnyTLS s.buffering
was seen and left alone.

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
