# Changelog

<!--
  Contributors: add a bullet point describing your change under [Unreleased].
  You don't need to add a PR reference or your name — CI opens an attribution PR.
-->

## [Unreleased]

### New features

- **Rule out filter matches before a response arrives:** `FlowFilter::could_match_response` uses request metadata without treating unknown response conditions as false. This lets callers avoid capturing responses their filters cannot match.
- **Serve the built-in proxy on your own listener:** `Proxy::serve` runs the same capturing proxy as `Proxy::start` on a listener you bound yourself, so a bind failure such as a port already in use is yours to handle before the proxy runs, and you can bind an ephemeral port and read it back. Forward mode serves a TCP listener or a Unix socket; reverse and SOCKS5 modes serve a TCP listener. `Proxy::start` is unchanged. ([#274](https://github.com/emanuele-em/proxelar/pull/274) by @emanuele-em)
- **Finish disk captures after a client disconnects:** with `Proxy::with_capture_completion` (or `CapturingHandler::with_capture_completion`), when a client stops reading a response before its end, the proxy keeps reading it from the origin, so `ProxyEvent::RequestComplete::body_file` still holds the complete body. This applies to disk capture of responses with a known length that fits `ProxyConfig::body_capture_limit`. `CaptureCompletion::new` sets how many captures finish at once and how long each may take; beyond either, the capture is discarded as before. `cancelled` stays `true` for these exchanges, because the client did not receive the whole response. Off by default. ([#272](https://github.com/emanuele-em/proxelar/pull/272) by @pirate)
- **Replays linked to their source:** a replayed request now records the flow it was replayed from. The TUI and web GUI show it at the top of the request detail, with the time, method and path of the original while it is still in the list. Session files and the API carry it as `replay_of` on the request, and `/api/v1/flows/{id}/replay` sets it. In the Rust API, set it with `ProxiedRequest::with_replay_of` on the request you send to the replay channel and read it with `ProxiedRequest::replay_of`. ([#208](https://github.com/emanuele-em/proxelar/issues/208))

### Bug fixes

- Fixed HTTPS over WireGuard being rejected by clients that verify DNS hostnames. TLS connections over TCP now get certificates for the name sent in ClientHello, and still use the destination IP when the client omits that name. ([#281](https://github.com/emanuele-em/proxelar/pull/281) by @pirate)
- Mark exchanges that end before response headers as proxy-generated in capture events, so inspectors do not report the placeholder `502` as an origin response. ([#282](https://github.com/emanuele-em/proxelar/pull/282) by @pirate)

## [0.9.0] - 2026-12-04

### New features

- **Proxy errors marked in a header:** error responses that Proxelar generates itself, such as a `502` when the upstream connection fails, carry `x-proxelar-proxy-error` with the underlying error, or the status text when there is none. Clients can tell them from the same status sent by the origin. Responses from the origin, route rules, Lua scripts and blocked interceptions are left unchanged. ([#261](https://github.com/emanuele-em/proxelar/pull/261) by @pirate)
- **Proxelar's TUI in your application:** `proxelar::tui::run` shows the traffic of a proxy you run with `proxyapi`, with the same inspection, interception and replay as the `proxelar` command. `InterceptConfig::intercept` is now public, so an application can combine its own interception callback with decisions made in the TUI. ([#262](https://github.com/emanuele-em/proxelar/pull/262) by @pirate)
- **DNS over TCP:** DNS mode now also answers queries over TCP, on the same port as UDP, and forwards them to the upstream resolver over TCP, reusing each upstream connection for later queries. A client that gets a truncated UDP answer can retry over TCP and get the whole answer through the same handler. Queries on one connection are answered as they complete, possibly out of order, and a connection that stays idle for 30 seconds is closed. See the `dns_allowlist` example. ([#268](https://github.com/emanuele-em/proxelar/pull/268) by @ajanon)
- **DNS over a connection you provide:** `Proxy::serve_connection_with_dns_handler` serves length-prefixed DNS queries, as sent over TCP, on one connection you already have: a TCP or Unix stream, or a child process's stdout and stdin combined with `tokio::io::join`. You decide how long that connection lives: it is never closed for being idle. ([#268](https://github.com/emanuele-em/proxelar/pull/268) by @ajanon)

### Bug fixes

- Fixed slow HTTP/1 downloads holding up other requests to the same server: when five responses from one server were still downloading, or their clients had stopped reading them, every other request to that server waited for one to finish. Proxelar now opens another connection instead. It still keeps at most five connections per server for reuse; a busy connection beyond those closes once its response ends. ([#264](https://github.com/emanuele-em/proxelar/pull/264) by @pirate)
- Fixed HTTP/1 headers kept in traffic history holding on to the whole read buffer of their connection, up to 128 KiB each, long after the response finished. Each request and response head now gets its own compact copy, so a long inspection session no longer retains hundreds of megabytes for small headers. ([#267](https://github.com/emanuele-em/proxelar/pull/267) by @pirate)
- Fixed the TUI traffic table showing the size of the stored preview instead of the whole response when bodies are captured to disk or exceed the capture limit. Replayed requests with a capture limit now count the whole response too. ([#262](https://github.com/emanuele-em/proxelar/pull/262) by @pirate)

### Updating from 0.8

- **`DnsConfig` is now `#[non_exhaustive]`:** build it with `DnsConfig::new` and set its fields, so new DNS options are not breaking changes. ([#268](https://github.com/emanuele-em/proxelar/pull/268) by @ajanon)
- **DNS mode also needs its TCP port:** it listens on UDP and TCP on the same port, so it fails to start when that TCP port is in use, and an address with port 0 is rejected. ([#268](https://github.com/emanuele-em/proxelar/pull/268) by @ajanon)

## [0.8.0] - 2026-12-02

### New features

- **Disk body capture in the Rust API:** `Proxy::with_body_capture_directory` and `CapturingHandler::with_body_capture_directory` stream response bodies into anonymous temporary files instead of memory, applying backpressure with bounded buffers. A complete capture is available as `ProxyEvent::RequestComplete::body_file`; `ProxyConfig::body_capture_limit` bounds each file. ([#234](https://github.com/emanuele-em/proxelar/pull/234) by @pirate)
- **Interception callbacks in the Rust API:** `InterceptConfig::with_handler` decides intercepted requests with an async Rust callback, awaited in the request task, instead of a UI answering `RequestIntercepted` events. The callback can forward, edit, block or answer each request. If the client cancels, the callback's future is dropped. ([#235](https://github.com/emanuele-em/proxelar/pull/235), [#238](https://github.com/emanuele-em/proxelar/pull/238) by @pirate)
- **Answer intercepted requests in the Rust API:** besides forwarding, editing or blocking a request, an interception decision can now answer it with your own response. `InterceptDecision::Respond` sends a status, ordered headers and a body. `InterceptDecision::RespondStream` streams the body, for example a saved file, to the client as it reads it instead of loading it into memory. ([#238](https://github.com/emanuele-em/proxelar/pull/238) by @pirate)
- **Serve your own listener:** `Proxy::serve_with_handler` serves a custom `HttpHandler` on a listener you bound yourself: a TCP listener, e.g. on an ephemeral port whose address you read back, or a Unix socket. Unix socket clients are identified by the credentials of their process (`ClientInfo::Unix`, `UnixClient`). See the `unix_socket` example in `proxyapi/examples/` (thanks @ajanon). ([#215](https://github.com/emanuele-em/proxelar/pull/215) by @ajanon)
- **Status classes in filters:** the TUI, web GUI and API filters accept `status:2xx`, `status:4xx` and the other status classes, so `status:4xx | status:5xx` selects every error response without listing codes. `status:404` and other values still match as before. ([#237](https://github.com/emanuele-em/proxelar/pull/237) by @pirate)
- **Filters for flows stored without bodies:** in the Rust API, `FlowFilter::parse_http_metadata` accepts only terms that read the method, URL, protocol, status, headers, and body length, and rejects free text, `body:`, `time:` and `duration:` terms. An application that keeps flows without their bodies can then not select one for the wrong reason, such as `!body:token` matching every empty body. ([#242](https://github.com/emanuele-em/proxelar/pull/242) by @pirate)
- **URL prefixes in filters:** `url_prefix:https://api.test/v1/` selects flows whose full URL starts with that text, case included, the way the `url_prefix` of routing rules matches. Unlike `url:`, it does not match a URL that only mentions the text later, such as in its query. ([#243](https://github.com/emanuele-em/proxelar/pull/243) by @pirate)

### Bug fixes

- Fixed HTTP/1 responses such as NPR podcast feeds being rejected when `Connection` names `Transfer-Encoding`; request framing validation remains unchanged. ([#226](https://github.com/emanuele-em/proxelar/pull/226) by @pirate)
- Include the proxy CA in generated TCP and HTTP/3 certificate chains so clients can match a CA public-key pin. ([#227](https://github.com/emanuele-em/proxelar/pull/227) by @pirate)
- Reject truncated intercepted uploads with HTTP 400 before opening an upstream connection. ([#228](https://github.com/emanuele-em/proxelar/pull/228) by @pirate)
- Fixed requests staying pending forever, in the interfaces and in interception, when the client cancels them or the exchange ends before the proxy has a response. They now complete with a truncated `502` and are marked as cancelled. ([#229](https://github.com/emanuele-em/proxelar/pull/229) by @pirate)
- Fixed responses recorded as complete when the client stopped reading them partway: their body is now marked truncated and the exchange as cancelled. ([#234](https://github.com/emanuele-em/proxelar/pull/234) by @pirate)
- Fixed small body chunks and tunnel handshakes waiting on Nagle's algorithm: client, upstream and raw tunnel TCP sockets now send each write right away. ([#230](https://github.com/emanuele-em/proxelar/pull/230) by @pirate)
- Fixed bursts of new client connections, such as many clients reconnecting after a restart, stalling before the proxy accepted them: the proxy listener now asks for a backlog of 4096 connections instead of 128. The operating system may cap it lower (`somaxconn`). ([#233](https://github.com/emanuele-em/proxelar/pull/233) by @pirate)
- Fixed `204 No Content` responses that carry `Content-Length: 0`, which some servers send, failing with `502 Bad Gateway`. Proxelar now forwards them without that field. A `204` with a nonzero `Content-Length` or with `Transfer-Encoding` is still rejected. ([#236](https://github.com/emanuele-em/proxelar/pull/236) by @pirate)
- Fixed Linux queueing several megabytes of unsent response data in memory for each slow client: once 512 KiB is waiting to be sent to a client, the proxy waits for that client before writing more, and streamed responses are read from upstream only as fast as the client takes them. ([#239](https://github.com/emanuele-em/proxelar/pull/239) by @pirate)
- Fixed a client whose upload broke off part way waiting up to 30 seconds for its `502`, while the origin kept waiting for the rest of the upload: the proxy now answers right away and closes the upstream HTTP/1 connection. ([#241](https://github.com/emanuele-em/proxelar/pull/241) by @pirate)
- Fixed HTTP/1 requests waiting behind a slow download: when all five connections to a server are busy, a queued request now uses the first connection that frees up instead of waiting for one particular connection. ([#246](https://github.com/emanuele-em/proxelar/pull/246) by @pirate)
- Fixed `--map-local` and `map_local` rules reading each file whole into memory before sending its first byte: files are now streamed to the client as it reads them, and `HEAD` responses carry the file's `Content-Length`. ([#245](https://github.com/emanuele-em/proxelar/pull/245) by @pirate)

### Dependencies

- Fixed a stack overflow advisory in `url` (RUSTSEC-2026-0592): it is now at least 2.5.9. heapless is updated to 0.9.4 for RUSTSEC-2026-0578. ([#223](https://github.com/emanuele-em/proxelar/pull/223) by @emanuele-em)
- Fixed an out-of-bounds read on malformed IPv6 extension headers in `etherparse`, used by WireGuard mode (RUSTSEC-2026-0596): it is now at least 0.16.1. ([#231](https://github.com/emanuele-em/proxelar/pull/231) by @pirate)
- RUSTSEC-2026-0620 in `curve25519-dalek` 4.1.3, used by WireGuard mode through `boringtun`, does not affect Proxelar: it only applies to the AVX-512 backend, which the 4.x series enables only on nightly Rust, and Proxelar is built with stable Rust. The dependency checks ignore it until `boringtun` moves to a patched release. ([#231](https://github.com/emanuele-em/proxelar/pull/231) by @pirate)

### Updating from 0.7

- **Client identity in the Rust API:** `HttpContext::remote_addr` is replaced by `HttpContext::client`, a `ClientInfo`. TCP clients are `ClientInfo::Ip(addr)`, carrying the address `remote_addr` held. `HttpContext` is now `#[non_exhaustive]`: build it with `HttpContext::new`. ([#215](https://github.com/emanuele-em/proxelar/pull/215) by @ajanon)
- **Cancelled exchanges in `ProxyEvent::RequestComplete`:** the variant has a new `cancelled` field. Use `..` in patterns and `cancelled: false` when you build the event. Serialized events without the field still load, and the field is left out when it is false. ([#229](https://github.com/emanuele-em/proxelar/pull/229) by @pirate)
- **Response files in `ProxyEvent::RequestComplete`:** the variant has a new `body_file` field. Set it to `None` when you build the event. With disk capture, the event's in-memory response body is empty and marked truncated; read the complete bytes from `body_file`. ([#234](https://github.com/emanuele-em/proxelar/pull/234) by @pirate)
- **New interception decisions:** `InterceptDecision` has new `Respond` and `RespondStream` variants, and it is now `#[non_exhaustive]`, so later decisions are not breaking changes. Add a wildcard arm where you match on it, and `RuleOutcome` from `RouteRules::apply`, which is now `#[non_exhaustive]` too. ([#238](https://github.com/emanuele-em/proxelar/pull/238) by @pirate)
- **Streamed `map_local` files in `RouteRules::apply`:** files served by `map_local` are now returned as the new `RuleOutcome::RespondStream`, whose body is a `ProxyBody` read from the file. Handle the new variant where you match on `RuleOutcome`. ([#245](https://github.com/emanuele-em/proxelar/pull/245) by @pirate)

## [0.7.0] - 2026-11-18

### New features

- **Use your own handler:** `Proxy::start_with_handler` runs a forward proxy with any `HttpHandler`, not only `CapturingHandler`. The `allowlist` example in `proxyapi/examples/` shows how (thanks @ajanon). ([#196](https://github.com/emanuele-em/proxelar/pull/196))
- **Filter DNS queries:** `DnsHandler` and `Proxy::start_with_dns_handler` run a DNS proxy that decides on each query. Blocked queries get NXDOMAIN and never reach the upstream resolver. See the `dns_allowlist` example (thanks @ajanon). ([#200](https://github.com/emanuele-em/proxelar/pull/200))
- **Filter raw TCP tunnels:** `HttpHandler::handle_tunnel` returns a `TunnelDecision` for CONNECT tunnels that carry neither TLS nor HTTP. A tunnel you close never contacts its target. The `allowlist` example covers it too (thanks @ajanon). ([#205](https://github.com/emanuele-em/proxelar/pull/205))
- **ARM64 containers:** the Linux container image now comes for both AMD64 and ARM64, built and smoke-tested on native runners, with HTTP/3 enabled. ([#201](https://github.com/emanuele-em/proxelar/pull/201))

### Bug fixes

- Fixed Python 3.13+ and other strict X.509 clients rejecting intercepted connections with `Missing Subject Key Identifier`. A root CA created by an older release is re-issued at startup with the same key, subject and validity, so clients that already trust it keep working. The previous certificate is kept as `proxelar-ca.legacy.pem`. ([#216](https://github.com/emanuele-em/proxelar/pull/216))

### Dependencies

- Fixed TLS and QUIC security advisories: rustls is now at least 0.23.46, quinn-proto 0.11.19 and quinn-udp 0.5.16. ([#200](https://github.com/emanuele-em/proxelar/pull/200), [#216](https://github.com/emanuele-em/proxelar/pull/216))
- Replaced chrono, which is no longer maintained, with jiff. ([#217](https://github.com/emanuele-em/proxelar/pull/217))
- Updated boring to 5.4 and quiche to 0.30 (both used for HTTP/3), tokio to 1.54 and toml to 1.2. ([#195](https://github.com/emanuele-em/proxelar/pull/195), [#209](https://github.com/emanuele-em/proxelar/pull/209), [#211](https://github.com/emanuele-em/proxelar/pull/211), [#213](https://github.com/emanuele-em/proxelar/pull/213))

### Updating from 0.6

- **Saved sessions:** sessions are now saved in format v3. Files saved by 0.6 or earlier are rejected with a version error, and there is no migration. ([#200](https://github.com/emanuele-em/proxelar/pull/200))
- **DNS names in the Rust API:** DNS handlers, overrides, query events and captured exchanges use `DnsName` instead of strings. Names compare whole labels, ignoring ASCII case, and serialize as escaped DNS presentation strings; ordinary domain names keep the same JSON shape. ([#200](https://github.com/emanuele-em/proxelar/pull/200))
- **The re-issued root:** clients that read `proxelar-ca.pem` from disk (`--cacert`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`) pick it up with no further step. If you installed the old root into a trust store, such as the system keychain, a strict client keeps failing until you install the new `proxelar-ca.pem` there. ([#216](https://github.com/emanuele-em/proxelar/pull/216))

## [0.6.1] - 2026-09-22

### Added

- Add a customizable TUI color theme system: a `--theme` flag / `config.toml` `theme` key selects `default`/`dark`/`light`, `system` (auto-detects terminal/OS appearance via `theme_dark`/`theme_light`), a bundled preset (`cyberdream`, `cyberdream-light`, `cyberdream-muted`, `rose-pine`, `rose-pine-dawn`, `tokyonight`, `tokyonight-day`, `dracula`, `alucard`, `catppuccin-mocha`, `catppuccin-latte`), or a custom theme file under `CA_DIR/themes/<name>.toml`. Custom and bundled theme files only need to override the colors they change; a `[colors]` table in `config.toml` also allows one-off overrides with no theme file. JSON highlighting uses the selected theme. Unknown theme names, unknown color keys, and invalid colors warn and fall back to the default palette rather than failing to start. `Theme::default()` reproduces every previously hardcoded ANSI color, so existing setups are unaffected until a theme is chosen. ([#190](https://github.com/emanuele-em/proxelar/pull/190) by @byt3m4st3r)
- Honor `$XDG_CONFIG_HOME` when resolving the directory holding the CA certificate/key, addons, and other proxelar state. When the variable is set to a non-empty absolute path, state lives in `$XDG_CONFIG_HOME/proxelar`; otherwise `~/.proxelar` is used as before. `--ca-dir` still overrides both. If `$XDG_CONFIG_HOME` points somewhere new while an existing `~/.proxelar` is present, proxelar prints a warning naming both directories, since state is not migrated. ([#177](https://github.com/emanuele-em/proxelar/pull/177) by @byt3m4st3r)

### Fixed

- Serialize the TUI theme system's appearance-detection tests on a shared guard so parallel test runs no longer race on the process-wide `COLORFGBG` environment variable. ([#190](https://github.com/emanuele-em/proxelar/pull/190) by @byt3m4st3r)

- Install Git in the container builder for BoringSSL patch setup, test container builds in pull requests, and allow independent container release recovery. ([#188](https://github.com/emanuele-em/proxelar/pull/188) by @emanuele-em)

- Build Linux ARM64 release artifacts on a native runner with a supported libclang, validate release builds in workflow pull requests, and allow release recovery against an existing tag. ([#186](https://github.com/emanuele-em/proxelar/pull/186) by @emanuele-em)

## [0.6.0] - 2026-09-13

### Added

- Add an optional `justfile` task runner for the documented build, test, lint, packaging, and coverage commands. ([#176](https://github.com/emanuele-em/proxelar/pull/176) by @byt3m4st3r)
- Add a native transport-neutral HTTP core with custom HTTP/1, direct HTTP/2, and ordered byte-safe headers across capture, replay, REST, and Lua. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Replace captured request and response header maps with `HeaderBlock`, exposing ordered iteration, case-insensitive lookup, duplicate-value lookup, append, replacement, and removal. The native HTTP/1 parser preserves interleaved duplicates, original field-name casing, and non-UTF-8 values, addressing #170. HTTP/2 retains duplicate-value order, but its `h2` adapter does not guarantee the original global wire order across different field names. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Carry ordered headers through intercept editing, TUI and web views, Lua hooks, replay, and session export. REST responses represent headers as ordered entries with text or base64 values, allowing arbitrary header bytes to survive JSON serialization without replacement characters. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Enable HTTP/3 by default in official CLI artifacts for reverse and WireGuard interception, including RFC 9220 WebSockets. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Add regression coverage for CONNECT backpressure in both directions, independent tunnel half-closes, cancellation and error propagation, Lua request-trailer preservation, and the exact SOCKS5 wire encoding of domain, IPv4, and IPv6 destinations. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Extend protocol tests to cover plaintext and TLS interception, pinned upstream destinations, HTTP/1 reverse WebSocket upgrades, Lua WebSocket edits and failures, HTTP/3 stream resets and driver shutdown, connection reuse after rejected requests, malformed binary content, and UDP/DNS listener lifecycle and timeout capture. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)

### Changed

- Remove Hyper from the `proxyapi` data path, public API, and production dependencies; it remains transitively in the CLI through Axum and as a dev-only protocol test dependency. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Bump native sessions to format v2 with ordered byte-safe header lists; v1 files are rejected explicitly instead of being decoded with lossy header semantics. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Compare header-value iterators directly when reconciling captured headers with hook edits, avoiding temporary header-value vectors while preserving duplicate-value order. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Simplify the protocol adapters by replacing the custom ready-frame stream with `futures_util::stream::iter`, making the infallible outbound connector constructor return `Self`, and removing obsolete dead-code allowances from the active HTTP/3 certificate path. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)

### Fixed

- Open a changelog attribution pull request instead of pushing directly to protected main, attribute only entries introduced by the source merge, and dispatch CI for the generated branch. ([#183](https://github.com/emanuele-em/proxelar/pull/183) by @emanuele-em)

- Cancel pending HTTP/2 handlers when the client resets its stream, releasing intercepted requests and upstream work. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Frame HTTP/1 `205 Reset Content` responses with `Content-Length: 0` so keep-alive clients complete the response and can reuse the connection. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Validate HTTP/3 Content-Length syntax and received body lengths. Reset malformed streams with `H3_MESSAGE_ERROR`, detect truncation before trailers or FIN, and retain HEAD/304 metadata and CONNECT tunnel behavior. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)

- Keep the negotiated HTTP/2 GOAWAY regression test accepting replacement connections when the drained peer closes during server shutdown. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Retire negotiated HTTP/2 upstream connections after GOAWAY or connection failure before dispatching the next request, while allowing existing response streams to drain. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Retire closed idle HTTP/1 upstream connections before reuse, including negotiated connections, without retrying requests whose bytes were already sent. Detect HTTP/2 stream resets while upload or response bodies await data so abandoned senders release their resources. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Remove IPv6 URI brackets before constructing the rustls server name for shared and negotiated HTTPS upstream connections. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Make the HTTP/1 application deadline opt-in so interactive interception retains its own 300-second deadline and can deliver its timeout response. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Preserve header order, casing, duplicate interleaving, and binary values in Lua short-circuit responses and their captured events. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Render multi-line request and response bodies in the TUI as separate rows instead of collapsing them into a single wrapped row. ([#178](https://github.com/emanuele-em/proxelar/pull/178) by @byt3m4st3r)
- Upgrade `h2` to 0.4.19 and require at least 0.4.16 to address RUSTSEC-2026-0258, which allowed undrained streams to queue unbounded empty DATA frames. Refresh the yanked `chacha20` 0.10.1 dependency to 0.10.2, update `event-listener` to 5.4.2 for RUSTSEC-2026-0221, and update `lru` to 0.18.4 for RUSTSEC-2026-0253. ([#176](https://github.com/emanuele-em/proxelar/pull/176) by @byt3m4st3r; [#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Replace `tokio-quiche` with a direct Tokio driver for the maintained `quiche` crate, removing Foundations and its unmaintained YAML dependencies without advisory exceptions or version pins. Keep the dependency graph publishable using released crates. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Preserve received HTTP/3 informational responses and request/response trailers through the protocol adapters. The direct driver processes every HEADERS event, retains header byte values and interleaved duplicate order, and validates trailer and informational-response semantics. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Drive QUIC retransmission timers, handshake deadlines, and packet pacing explicitly. Bound UDP and body queues, isolate stream resets and backpressure, cancel abandoned stream tasks, and close connection tasks when their listener stops. Replace cached connections after GOAWAY without failing the next request. Wait for peer SETTINGS before opening an extended CONNECT WebSocket. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Configure HTTP/3 TLS directly from in-memory certificate material, removing temporary certificate/key files. Preserve the configured rustls upstream trust and hostname checks through BoringSSL verification, and mint cached WireGuard leaf certificates for the client's SNI. Remove URI brackets before resolving or verifying IPv6 literals and encode IPv6 certificate identities as IP subject alternative names. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Prevent CONNECT tunnels from stalling when either direction encounters backpressure. Request-body forwarding and response-body forwarding now progress independently, so a full request buffer cannot block a ready response and a full response queue cannot block incoming request bytes. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Preserve CONNECT half-close behavior: reaching request EOF closes only the application's read side, and closing the application's write side finishes the response body while allowing remaining request bytes to arrive. Dropping an unfinished response body cancels pending request forwarding; inbound body errors and unsupported CONNECT trailers are surfaced through the response stream while it remains open. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Preserve buffered request trailers when a Lua hook leaves the wire body unchanged, including ordinary header-only edits. Lua failures continue to log and pass the original request through, including its trailers. Replacing the body still discards the original trailers so checksums or other metadata for the previous body are not forwarded with the replacement. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Encode bracketed IPv6 destinations correctly when chaining through a SOCKS5 upstream proxy. URI brackets are removed before IP parsing, and IPv6 literals are sent with the SOCKS5 IPv6 address type and 16 address bytes instead of being treated as domain names; domain-name and IPv4 forwarding retain their respective wire formats. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Respect HTTP/1.0 upstream connection lifetimes. Responses without an explicit keep-alive token now close the client connection after the response rather than leaving an implicitly closing connection available for reuse. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Apply shared response-body suppression to the HTTP/1, HTTP/2, and HTTP/3 server paths. HEAD responses and statuses that forbid content, including informational responses, 204, 205, and 304, no longer emit supplied body bytes. Successful CONNECT responses remain eligible to carry tunnel data over HTTP/2 and HTTP/3. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Normalize negotiated HTTP/2 upstream requests and HTTP/3 reverse-proxy requests, including their WebSocket paths, before dispatch. Proxy credentials are removed, duplicate Cookie values are joined with `"; "`, and protocol adapters derive the appropriate authority fields and filter connection-specific headers before forwarding. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)
- Keep WireGuard's shared UDP receive loop responsive when an HTTP/3 flow queue is saturated. Datagram dispatch no longer waits for space in one flow's queue: it drops that datagram and continues servicing other traffic. Closed flow queues return ownership of the datagram so the stale flow can be removed and dispatch can continue. ([#182](https://github.com/emanuele-em/proxelar/pull/182) by @emanuele-em)

## [0.5.1] - 2026-07-31

### Added

- Publish `.deb` packages for `x86_64` and `aarch64` Linux alongside the existing release archives.
- Publish the container image to `ghcr.io/emanuele-em/proxelar` on every release, with build provenance attestation.
- Document winget as an installation channel now that the package is available on the Windows Package Manager.
- Document Docker/Podman on the installation page, which previously listed it only in the README.

### Fixed

- Build the container image with `--locked` so it resolves the same dependency versions as the released binaries.

## [0.5.0] - 2026-07-25

### Added

- Show the generated WireGuard client profile as an importable QR code in the empty TUI and authenticated web GUI, and at terminal startup.
- Add versioned native sessions, HAR import/export, curl and raw HTTP export, default secret redaction, and body truncation metadata.
- Add shared boolean flow filters, decoded content-aware body views, and lossless text/hex request-body editing across the TUI, web GUI, and REST API.
- Add privilege-free WireGuard, SOCKS5, UDP DNS, and fixed-target raw UDP modes, raw TCP observation, and upstream HTTP CONNECT/SOCKS5 chaining.
- Add lossless structured Protobuf wire-field and MessagePack JSON editors in the TUI and web intercept flows.
- Add declarative local/remote maps, redirects, mocks, and request-header rules.
- Add a bearer-token headless API for sessions, filtering, content, replay, clearing traffic, and intercept decisions.
- Add automatic Lua hot reload, optional WebSocket frame modification, and an isolated Chromium-family proxy profile launcher.
- Add versioned Lua addon manifests, complete SHA-256 package verification, safe atomic local installation, catalog discovery, and CLI inspect/verify/install/list/select workflows.

### Changed

- Use the Android-compatible `proxelar-wg.conf` client-profile name instead of a tunnel name longer than WireGuard's 15-character limit.
- Restore `proxyapi`'s `#![forbid(unsafe_code)]` guarantee by removing the unsafe native-Lua-module runtime and its separate Windows distribution; Lua addons remain portable and pure Lua.
- Use distinct ECDSA private keys for generated leaf certificates instead of reusing the root CA key.
- Reconcile stale transfer/content encoding headers and `Content-Length` after intercepted or replayed body edits.
- Produce SHA-256 checksums, SPDX SBOMs, and GitHub provenance attestations for release artifacts.
- Document the session compatibility policy, capture topology, architecture, and security threat model.

### Fixed

- Keep web GUI credentials out of query strings and downloadable assets by exchanging a URL-fragment bootstrap token for an `HttpOnly`, `SameSite=Strict` session cookie.
- Detect extension HTTP methods such as `PROPFIND` when classifying inspected streams.

## [0.4.8] - 2026-07-18

### Fixed

- Allow the web GUI WebSocket to connect when Proxelar is opened through a same-origin LAN IPv4 address, IPv6 address, or hostname instead of rejecting every non-`localhost` origin.
- Compare the WebSocket `Origin` authority with the request `Host`, including explicit ports and bracketed IPv6 hosts, while continuing to reject malformed, missing, or cross-origin values.
- Preserve the existing WebSocket access-token requirement, with regression coverage for missing and incorrect tokens as well as invalid origins.

### Changed

- Raise the minimum supported Rust version and pinned development toolchain to Rust 1.97.1, including CI, release builds, documentation, and the Docker builder image.
- Deny compiler warnings through Cargo 1.97's workspace configuration so local builds, tests, and CI share the same warning policy.
- Update the Rust dependency set, including mlua 0.12, tokio-tungstenite 0.30, and reqwest 0.13, and adapt Lua string/body handling to the current APIs without changing script error pass-through behavior.
- Update the GitHub Actions dependencies used for checkout, artifact upload/download, Pages deployment, and release automation.

## [0.4.7] - 2026-06-14

- Lua hooks now receive decompressed `gzip`, `deflate`, and `br` bodies and re-encode the result to the original `Content-Encoding` on the way out (with `Content-Length` refreshed), so scripts always work on plaintext. Removing or changing the `Content-Encoding` header in a hook now rewrites the wire body correctly even when the Lua-visible body is unchanged.

## [0.4.6] - 2026-06-10

- Add `--allow-c-modules` to let Lua scripts load native C modules such as lua-protobuf (unsafe mode, off by default); Windows ships a separate `-cmodules` release archive bundling `lua54.dll`.
- Add a `--quiet` (`-q`) flag that suppresses per-request output in terminal mode, so Lua script `print()` output can be read on its own.

## [0.4.5] - 2026-05-24

- Add upstream HTTPS trust policy configuration for default roots, extra CA files, CA-only trust, and insecure debugging.
- Accept HTTP/2 client connections in forward and reverse proxy modes while preserving HTTP/1.1 upstream forwarding invariants.
- Emit visible flow events for Lua short-circuits, intercept drops, replay failures, and upstream proxy errors.

## [0.4.4] - 2026-05-01

- Add an optional body capture limit so large uploads/downloads can stream safely while preserving the default unlimited capture behavior.
- Fix the Homebrew formula bump step in the release workflow.
- Dependency updates: rand 0.10.1, actions/upload-pages-artifact 5, softprops/action-gh-release 3
- Replace CLAUDE.md with compact AGENTS.md contributor instructions

## [0.4.3] - 2026-04-12

- Request table now shows nine columns — Time, Proto, Method, Host, Path, Status, Type (content-type), Size, Duration — in both TUI and web GUI
- Filter expanded to all nine columns: `time:14:`, `proto:https`, `method:GET`, `host:github`, `path:/api`, `status:200`, `type:json`, `size:1KB`, `duration:slow`
- Web GUI: replaced the method dropdown with a unified `column:value` search bar matching TUI behaviour
- Semantic per-column color coding — each protocol, method, status range, content-type category, size tier, and duration tier has its own distinct color in both interfaces
- Dependency update: tokio 1.51.1

## [0.4.2] - 2026-04-11

- WebSocket inspection — connections appear as `WS⇄` / `WS✓` rows in the TUI and web GUI; click or select to browse individual frames with direction, opcode, size, and payload preview
- Column-scoped filter in TUI — use `method:GET`, `status:404`, `host:example`, `path:/api`, `size:1.5KB` to narrow the table to a single column; plain text falls back to the existing all-fields search
- TUI filter status bar no longer shows intercept-only shortcuts (`f`, `e`) when a filter is active but intercept is off

Full release notes: [micheletti.io/proxelar-042](https://micheletti.io/proxelar-042/)

## [0.4.1] - 2026-04-05

- Docker/Podman support — official `Dockerfile` and `compose.yml` for containerized deployments
- `?` help menu in TUI and web GUI listing all keyboard shortcuts
- Request replay from TUI (`r` key) and web GUI button — resend any captured request instantly
- Dependency updates: tokio 1.51, mlua 0.11.6, hyper 1.9

## [0.4.0] - 2026-04-04

### Intercept mode

- Pause any HTTP/HTTPS request mid-flight and decide what to do before it reaches the server
- **TUI**: press `i` to toggle intercept; pending requests appear as `⏸` rows; `f` to forward, `d` to drop (504), `e` to edit inline
- **Web GUI**: intercept toggle button in the toolbar; click a pending row to open the editor panel with method, URI, headers, and body fields; Forward / Drop buttons
- Inline request editor in TUI — no external `$EDITOR` required; full cursor navigation, line editing, binary body warning
- Two-step edit flow: edit freely → `Esc` to stage → `f` to forward (with or without changes)
- Parse error feedback: editor stays open with a red border when the request line is malformed
- Toggling intercept off automatically forwards all pending requests so clients never hang
- `InterceptConfig` and `InterceptDecision` types exported from `proxyapi` for programmatic use
- Stable ID correlation between `RequestIntercepted` and `RequestComplete` events
- XSS fix in web GUI header editor (DOM construction instead of `innerHTML`)
- Multi-value header preservation (`append` instead of `insert`) in both TUI and web editors
- Documentation page: [Intercept & Modify Traffic](https://proxelar.micheletti.io/intercept.html)

## [0.3.0] - 2026-03-29

- Lua scripting system with `on_request` and `on_response` hooks via `--script` flag
- Embedded Lua 5.4 via mlua (vendored, zero system dependencies)
- Short-circuit responses from scripts (block requests, mock API endpoints)
- Script errors never crash the proxy — logged and passed through
- `scripting` feature flag (enabled by default, opt out with `--no-default-features`)
- 13 example scripts covering header injection, domain blocking, API mocking, CORS, traffic logging, HTML rewriting, cookie stripping, and more
- mdBook documentation at proxelar.micheletti.io

## [0.2.0] - 2026-02-21

- Complete rewrite from Tauri desktop app to CLI tool
- Three-crate workspace: `proxelar-cli`, `proxyapi`, `proxyapi_models`
- Three interface modes: terminal, TUI (ratatui), web GUI (axum + WebSocket)
- Forward proxy with CONNECT tunneling and HTTPS MITM interception
- Reverse proxy mode with URI rewriting
- hyper 1.x migration with rustls 0.23 and tokio-rustls 0.26
- `HttpHandler` trait for extensible request/response interception
- Per-host leaf certificate caching with moka
- Built-in certificate download server at `http://proxel.ar`
- Unified event pipeline with bounded mpsc channel
- Integration tests for CA, cert server, forward proxy, reverse proxy, and serialization
- Cross-platform CI (Ubuntu, macOS, Windows) with MSRV verification
- cargo-deny license and vulnerability auditing
- Cross-platform release workflow with binary artifacts
- License changed to MIT-only

## [0.1.6] - 2023-04-14

- Migration from eframe to Tauri + Yew frontend
- Filter option for requests
- Row selection in Tauri UI
- Delete request functionality
- Tauri events instead of polling
- Pause proxy functionality
- Hover text for table rows
- CI/CD checks for lint and format

## [0.1.5] - 2023-02-26

- Delete single request button
- GUI and bug fixes
- Check before rendering right panel

## [0.1.4] - 2023-02-24

- Listening interface and port selection

## [0.1.3] - 2023-02-22

- Consistent request/response types
- Fix crash on clear
- Layout improvements for top table

## [0.1.2] - 2023-02-21

- Filter by HTTP request method (combobox)
- Expose raw HTTP method for efficient comparison

## [0.1.1] - 2023-02-20

- Initial public release
- MITM proxy with eframe GUI
- HTTPS interception with self-signed certificates
- Request/response inspection
- Custom certificate generation guide
