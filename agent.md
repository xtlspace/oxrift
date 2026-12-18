# Oxrift development guide

## Project scope

- Oxrift is a Rust proxy core with one configuration model. An instance can host local listeners and managed nodes together.
- Keep native configuration in YAML 1.2. The public field names and examples live in [the configuration reference](docs/configuration.md). Update the reference in the same change as any configuration behavior.
- Use `D:\daidajian\shuv2b` as a read-only API compatibility reference. Make Oxrift changes in this workspace.

## Code layout

Use a Cargo workspace. Create directories as their responsibilities take shape.

| Location | Responsibility |
| --- | --- |
| `apps/proxy/src/` | Program entry point, commands, and startup and shutdown. |
| `crates/proxy-core/src/protocol/` | Wire formats, handshake, and protocol behavior. Give each protocol its own module. |
| `crates/proxy-core/src/transport/` | Shared network and transport handling. |
| `crates/proxy-core/src/security/` | Reusable transport security, including TLS, REALITY, and shared cryptographic initialization. |
| `crates/proxy-core/src/relay/` | Bidirectional forwarding, buffer budgets, backpressure, and connection cleanup. |
| `crates/proxy-core/src/routing/` | Rule matching and outbound selection. |
| `crates/proxy-core/src/dns/` | Name resolution and DNS upstream selection. |
| `crates/proxy-core/src/users/` | Authentication, session ownership, and per-user limits. |
| `crates/proxy-config/src/` | Configuration schema, sources, validation, and reload. |
| `crates/panel-adapters/src/` | Panel lifecycle contracts and interface-specific adapters, starting with `v2node/`. |

- Name files and directories for their responsibility. Keep related code together and split it when it starts to change for separate reasons. Use names such as `user_sync` and `traffic_report`.
- Keep entry points small. Assemble the application there, validate input at the boundary, and pass typed settings to the core. Keep YAML, subscription formats, and panel HTTP responses in their respective adapters.
- Prefer direct control flow, descriptive names, small public APIs, and shared code where the behavior is genuinely shared. Comment on protocol constraints, accounting semantics, and lifecycle decisions. Use `rustfmt` and `clippy`.
- Give connections and background tasks an owner, a cancellation path, and a cleanup path. Keep queues bounded. Review allocations, shared locks, and buffer retention on the forwarding path.

## Configuration and panel behavior

- Version the native schema with `schema_version`. Use `snake_case`, stable names for references, ordered lists for rules, and explicit units. Report unknown fields, duplicate keys, invalid references, and unsupported combinations with the source and field path.
- Keep TUN DNS and Fake-IP mappings local to the selected proxy configuration. Route transparently captured TCP and UDP through the existing router. Bypass TUN for the core's upstream connections and restore platform settings on shutdown.
- Use the singular spelling `nameserver` in every public DNS field name, including mappings and lists such as `dns.nameserver` and `dns.bootstrap_nameserver`.
- Use named proxy and rule providers. Providers supply the content allowed by their declared types. Validate complete updates before activation and retain the last valid snapshot on refresh failure.
- Put process settings and configuration source declarations in `oxrift.yaml`. Map custom names to local proxy files under `config_files` and to adapter settings under `remote_configs`. With no sources configured, log a warning and stay running.
- Select system proxy and TUN inbounds in oxrift.yaml by local configuration instance and inbound name. Permit multiple named TUN definitions and open only the selected device. Keep local OS controls out of remote policies.
- Put `inbounds`, `user_sets`, `outbounds`, `routing`, `dns`, and `geodata` in the local proxy file. Isolate settings, references, users, and caches across local files and remote bindings. Resolve relative paths against the file that declares them.
- Keep the outbound source binding field spelled `sendThrough`. Accept IPs and CIDRs as individual values or list entries. Accept `origin` and `srcip` as scalar values only.
- Use `interface: v2node` for V2Node bindings. Each binding supplies a URL, a token as a literal string or secret reference, and assigned `node_ids`. The `shuv2b` node API looks up one ID at a time. Load runtime node settings and users from the panel.
- Select the adapter by interface in the configuration and application layers. Keep node synchronization and reporting on shared contracts so adding an interface requires its own configuration and adapter. Keep the core, runtime lifecycle, and accounting independent of V2Node HTTP details and assumptions.
- Scope configuration snapshots, user state, online reporting, and traffic batches by interface, binding name, and node ID. Use panel-provided intervals. Validate business errors in response bodies, handle `304` separately from an empty list, and apply confirmed user revocations to existing connections as well as new ones.
- Check listener conflicts across managed and manual nodes. Apply validated settings per node. A failed listener update keeps the previous listener active while user updates proceed independently. Preserve traffic batches until their outcome is known. Replay a batch after confirming it was not applied, or use the panel's idempotency mechanism.

## Protocol interoperability

- Implement proxy protocols from their specifications and observed interoperability behavior. Use other proxy projects as references and test peers. Keep Oxrift's protocol source original.
- The initial protocol scope is VLESS and Shadowsocks, with RAW (TCP), gRPC, WebSocket, HTTP/2, TLS, and REALITY where the protocol permits the combination.
- Support Hysteria2 and TUIC v5 over their native QUIC transport. Keep their QUIC options on their protocol pages. Preserve Hysteria2 bandwidth direction when mapping panel values and support both negotiated Brutal and BBR.
- Model proxy protocol, transport, and transport security as separate settings. Allow supported combinations and validate the full combination before activation. Keep protocol-specific transports and options with the protocol where the wire format requires them.
- Preserve interoperability in both directions. For supported combinations, verify that independent clients connect to Oxrift servers and that Oxrift clients connect to independent servers. Use reference implementations and record their versions when qualifying changes to handshakes, framing, credentials, or defaults. Account for limitations in a particular peer or version when interpreting results.
- Preserve wire behavior when extending protocol, transport, or security support. The prerelease configuration schema can change without a legacy loader.
- Exercise supported combinations against Xray, Mihomo, and sing-box where the peer exposes that combination. Use the Linux test host for comparable benchmarks that track per-connection memory, error rates, and p99 latency under many users.

## Documentation

- Keep project documentation in `docs/`. Use English for this guide and clear, practical language for user-facing documentation.
- Build the GitHub Pages site from the same Markdown files with VitePress. Keep site navigation in `docs/.vitepress/config.mts` and run `npm ci --prefix docs` followed by `npm run build --prefix docs` to verify documentation changes locally.
- Follow Mihomo's documentation structure for configuration topics. Start with a small working example, then explain each field, its required status or default, and any behavior users need to operate it.
- Cover both configuration files in the main field reference. Keep runnable server and client examples in the example page and give DNS and routing their own pages.
- Give inbounds and outbounds a common-fields page for each direction and a page for each protocol. Show the supported fields in protocol examples, comment out mutually exclusive alternatives, and link to the reusable transport and security references. Keep UoT, sing-mux, and other protocol-specific settings on the relevant protocol pages. Keep XHTTP variants on the XHTTP page.
- Mark user-defined YAML mapping keys with inline comments. Show where each name is referenced and distinguish fixed field names and accepted values in examples.
- Include a short example of nested configuration on its parent reference page. Link the field or selectable type to its dedicated reference below the example.
- Use literal example values for UUIDs, passwords, tokens, and keys that accept strings. Show file paths for fields that read files, such as TLS and REALITY private keys. Omit environment-variable syntax and setup from user-facing documentation.
- Write for someone configuring or maintaining Oxrift. Record settled requirements as project guidance and keep user-facing pages focused on the product.

## Git and local testing

- Commit each verified implementation step separately.
- Keep incremental compilation and debug information disabled in the development profile by default. Use cargo check for compile-only validation and build executables when runtime testing requires them.
- Reuse workspace build directories and dependency caches. Check available disk space before downloading large fixtures, peer binaries, or toolchains. Keep one reusable copy and remove task-generated duplicate archives and build directories after verification.
- Publish one standalone release asset named licenses containing the Oxrift license and the deduplicated third-party notices for all release targets. Include it in SHA256SUMS.
- Keep test scripts, fixtures, test reports, logs, credentials, and generated keys in ignored local paths or outside the worktree. Stage only files intended for publication.
