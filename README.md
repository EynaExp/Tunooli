# Tunooli

A **minimal, easy-to-use, profile-driven reverse tunneling framework** for authorized penetration testing, written in Rust.

A proxy + agent reverse tunneling framework with an interactive console, TUN routing, chained pivots, and a profile-driven stealth wire protocol: **HTTP/3 WebTransport**, WebSocket fallback, HMAC-gated decoy serving, and padded, replay-protected encryption. The agent needs **no root** even in L3/TUN mode.

## Quick start

```sh
# Terminal 1 — proxy (prints PSK + SERVER_KEY; auto-generates both)
sudo ./Tunooli proxy --socks 127.0.0.1:1080

# Terminal 2 — agent (paste PSK and SERVER_KEY)
./Tunooli agent -c <proxy-ip>:443 -p <PSK> --pin <SERVER_KEY>
```

Point tools at `127.0.0.1:1080` (SOCKS5). `./Tunooli` builds release binaries automatically on first run (lowercase `./tunooli` alias is kept for convenience).

**No root?** Use an unprivileged port on both sides: `./Tunooli proxy -l 0.0.0.0:8443 --socks 127.0.0.1:1080` and `./Tunooli agent -c <proxy-ip>:8443 ...`. Alternatively grant the capability once: `sudo setcap cap_net_bind_service=+ep ./target/release/tunooli-proxy` (Linux), then bind 443 without sudo.

For a local lab without TLS: add `--carrier ws` to both commands.

## Modes & examples

**L3 / TUN (unprivileged agent):**
```sh
# On the proxy (needs root / CAP_NET_ADMIN)
sudo ./Tunooli proxy --tun tunooli0 --tun-addr 10.10.0.1/30 --route 10.0.0.0/24 --socks 127.0.0.1:1080
# On the target (no root, no TUN)
./Tunooli agent -c <proxy-ip>:443 -p <PSK> --pin <SERVER_KEY>
# Or in the console: route_add 10.0.0.0/24
```
Proxy owns the TUN interface; the agent runs a pure-Rust `smoltcp` userspace TCP/IP stack with AnyIP, turning raw IP packets into real outbound connections. No agent privileges or system routes on the target.

**Chained tunnels (multi-hop):**
```
proxy console: session 1
proxy console: listener_add 0.0.0.0:11601 127.0.0.1:443
agent B:       ./Tunooli agent -c <agent-A-ip>:11601 -p <PSK> --pin <SERVER_KEY>
```
Repeat `session 2; listener_add ...` for 3+ hops. Verified live with a 3-hop chain.

**Agent bind mode (proxy dials agent):**
```sh
./Tunooli agent -b 0.0.0.0:11601 -p <PSK> --pin <SERVER_KEY> --name label
# proxy console: connect_agent <agent-ip>:11601
```

**Persistent identity / auto-reconnect:** start the proxy with `--server-key <64-hex>` so its public key stays the same across restarts; the agent reconnects automatically with exponential backoff. Use `--name` to label agents in `sessions`.

**TLS & profiles:** `--cert`/`--key` for your own certs (H3 self-signs if omitted), `--profile <file>` for shaping (padding bucket, idle jitter, rate limit, chaff flag, SNI/ALPN/path, decoy document).

## Proxy console

```
sessions                          # list agents ([id] name)
session <id>                      # select active agent
socks <addr>                      # start SOCKS5
forward <local_addr> <host:port>  # local TCP forward through active agent
listener_add <bind> <to>          # chained pivot on agent -> proxy-side <to>
listener_list / listener_stop <id>
connect_agent <host:port>         # dial an agent in -bind mode
route_add <cidr> / route_del <cidr> / routes
tun_stop
quit
```

`-n` runs without stdin (until Ctrl-C); `--exec "cmd1; cmd2"` runs commands non-interactively.

## Architecture

```
tools ──SOCKS5 / TUN──▶ tunooli-proxy ──(profile-shaped H3 or WS)──▶ tunooli-agent
                         console / API       reverse connect + decoy     │ listener_add
                                                                        ▼
                                                                 tunooli-agent (hop 2)
```

| Crate | Role |
|---|---|
| `tunooli-profile` | TOML profile parsing, validation, padding/jitter |
| `tunooli-proto` | X25519 + HKDF + HMAC mutual auth with pinned key, ChaCha20-Poly1305 padded frames, replay protection, multiplexed messages |
| `tunooli-transport` | HTTP/3 WebTransport (`wtransport`/QUIC) + WebSocket carriers, HMAC `x-session` gate, decoy HTTP fallback, rate pacing |
| `tunooli-core` | Bidirectional per-session flow engine, SOCKS5, forwards, chained listeners, `tun` + `smoltcp` L3 userspace stack, keepalive, reconnect epoch |
| `tunooli-proxy` / `tunooli-agent` | CLIs |

## Prebuilt binaries

Release `v0.1.0` on this private repo contains per-platform archives with both binaries, the `./tunooli` / `Tunooli.bat` launcher, `profiles/`, `decoy/`, and docs:

| Archive | Platform |
|---|---|
| `linux-x86_64.tar.gz` / `linux-x86_64-static.tar.gz` | Linux x86-64 (glibc / static musl) |
| `linux-arm64.tar.gz` / `linux-arm64-static.tar.gz` | Linux ARM64 (Raspberry Pi 4/5, ARM cloud) |
| `linux-armv7.tar.gz` | Linux ARMv7 (Raspberry Pi 2/3, ARM boards) |
| `linux-x86.tar.gz` | Linux 32-bit x86 |
| `windows-x86_64.zip` / `windows-x86.zip` | Windows 64-bit / 32-bit (uses Wintun for TUN) |
| `macos-arm64.tar.gz` / `macos-x86_64.tar.gz` | macOS Apple Silicon / Intel |

Prebuilt binaries are on the private repo so release assets stay private. `scripts/build-all.sh` documents the cross-build toolchain matrix.

## Build & test

`rust-toolchain.toml` pins Rust 1.93.0.

```sh
make lint    # clippy -D warnings + fmt check
make test    # cargo test --workspace
make release
```

**20 tests**, including 6 end-to-end integration tests (`crates/tunooli-core/tests/tunnel.rs`, `l3.rs`): real carriers, handshakes, TCP relays, decoy serving, wrong-PSK rejection, two- and three-hop chains, and the userspace AnyIP TCP/IP stack.

Also verified with real release binaries:
- WS + H3 SOCKS5, local TCP forward, decoy HTTP response, wrong PSK/pin rejection
- Live 3-hop chain (`Proxy ↔ A ↔ B ↔ C`) with `listener_add`, confirmed by `ss -ltnp` and breaking the middle hop
- L3/TUN across a Linux network namespace: privileged proxy TUN → tunnel → unprivileged agent (`setpriv --reuid=1000`) → `smoltcp` → HTTP server; `curl` returned `L3_TUN_OK` / `200 OK`
- `-bind` / `connect_agent` mode, `-name` session labels, and auto-reconnect after proxy restart with `--server-key`

## Scope

For authorized engagements and lab use. Stealth means blending into permitted web traffic and avoiding trivial signature/reputation detection, not defeating a determined inspector. L3 userspace stack currently relays TCP; UDP/ICMP in the userspace stack, DoH carrier, WebUI, and session resume are not implemented yet.
