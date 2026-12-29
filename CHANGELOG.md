# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.10](https://github.com/May-Agent/heel/compare/heel-v0.10.9...heel-v0.10.10) - 2026-12-29

### Fixed

- *(windows)* let the shell query the common application data directory
- *(windows)* preserve shell access to temporary scripts and test alias isolation
- *(windows)* resolve temporary names within the private profile
- *(windows)* permit synchronous volume queries for granted drive paths
- *(windows)* allow metadata queries on granted path components
- *(macos)* own the log follower before initializing the denial reader
- *(macos)* let the sandbox runner reap commands before teardown
- *(macos)* let builds opt in to Xcode component discovery
- *(linux)* create runner stdio pipes close-on-exec
- *(linux)* retire broker workers when the last filtered task exits
- *(linux)* return EEXIST on existing ancestors of granted paths
- *(linux)* return EEXIST on existing granted targets and audit allowlist writes
- *(windows)* gate test-only acl::grant behind cfg(test)
- *(windows)* skip persistent ACL writes when ALL APPLICATION PACKAGES grants access
- *(windows)* skip unwritable ancestor traverse grants when SeChangeNotifyPrivilege is enabled
- *(linux)* record strict-mode allowlist read denials when auditing file reads
- *(child)* make wait cancel-safe, close piped stdin, and expose ChildControl

### Other

- *(windows)* trace name queries through the full AppContainer suffix
- *(windows)* distinguish supplied temp variables from AppContainer paths
- *(windows)* check both Win32 spellings of the private temp directory
- *(windows)* check confined directory removal and both junction guarantees
- *(windows)* distinguish the directory and junction operations in the sandbox
- *(windows)* measure command path access on a disposable volume
- *(windows)* isolate the volume root check without widening ancestor access
- *(windows)* compare native name and directory queries in the same container
- *(windows)* exercise granted paths from the command processor
- *(linux)* wait for a visible worker before sampling broker descriptors
- *(linux)* inspect broker descriptors while the command is alive
- *(linux)* update broker diag tripwire allowlist for files_brokered
- *(child)* gate repeated wait cancellation on stdin EOF instead of sleep

## [0.10.9](https://github.com/May-Agent/heel/compare/heel-v0.10.8...heel-v0.10.9) - 2026-12-03

### Fixed

- *(build)* omit raw curl stderr from heel-shim fallback warning

## [0.10.8](https://github.com/May-Agent/heel/compare/heel-v0.10.7...heel-v0.10.8) - 2026-12-03

### Added

- *(sandbox)* add SandboxConfigBuilder::allow_loopback_outbound

### Fixed

- *(network)* set NO_PROXY for loopback when allow_loopback_outbound is enabled
- *(linux)* build embedded heel-shim as static musl from checkout and install
- *(linux)* allow TCP sockets in seccomp when allow_loopback_outbound is set

### Other

- add explicit '-' stdin mode to heel-shim
- disable stow test sandbox when running heel's own sandbox suite

## [0.10.7](https://github.com/May-Agent/heel/compare/heel-v0.10.6...heel-v0.10.7) - 2026-12-01

### Fixed

- *(linux)* define SYS_kexec_file_load on aarch64-unknown-linux-musl

## [0.10.6](https://github.com/May-Agent/heel/compare/heel-v0.10.5...heel-v0.10.6) - 2026-11-30

### Fixed

- *(cli)* expose --process-isolation flag for non-userns containers
- *(linux)* re-anchor broker O_PATH handles to host mountns
- *(linux)* build static musl heel-unix-runner and cover .git/config in WriteDenylist::except
- *(linux)* handle musl libc integer widths for ioctl and msg_controllen

## [0.10.5](https://github.com/May-Agent/heel/compare/heel-v0.10.4...heel-v0.10.5) - 2026-11-29

### Fixed

- *(linux)* reap zombie ptrace tracees when releasing frozen siblings

## [0.10.4](https://github.com/May-Agent/heel/compare/heel-v0.10.3...heel-v0.10.4) - 2026-11-29

### Other

- *(linux)* bypass seccomp for non-directory read opens by default
- *(linux)* resolve clippy lints in broker hot path
- *(linux)* optimize seccomp broker hot path

## [0.10.3](https://github.com/May-Agent/heel/compare/heel-v0.10.2...heel-v0.10.3) - 2026-11-29

### Added

- *(linux)* add explicit subreaper process isolation mode without user namespaces

### Fixed

- *(linux)* classify AppArmor EACCES across userns bootstrap steps

## [0.10.2](https://github.com/May-Agent/heel/compare/heel-v0.10.1...heel-v0.10.2) - 2026-11-28

### Added

- add per-command PTY spawn with terminal isolation
- *(unix)* synchronize live grants and dynamic read denials
- *(unix)* run each sandbox inside a persistent OS-isolated runner

### Fixed

- *(linux)* relocate ruleset, broker, and inherited fds before dup2 in pre_exec
- handle procfs PTY slave fd links in Linux broker and Windows clippy
- *(linux)* preserve caller SO_PEERCRED for multi-threaded Unix socket clients
- *(ci)* run cargo-audit directly so merge_group does not fail on Checks API 404
- *(linux)* preserve caller SO_PEERCRED on single-threaded Unix socket connect
- *(macos)* allow Unix domain sockets inside writable granted paths and working_dir
- *(linux)* preserve supervised child stdio pipes and send pool ruleset fds over SCM_RIGHTS

### Other

- Exercise resets through a runnable Linux credential probe
- Compare runner credential slots without copying parse errors
- Preserve fixed credential resets in the Linux sandbox
- Revert "ci: skip stow on Windows ARM64"
- skip stow on Windows ARM64
- replace rust-cache with water-rs/stow
- assert denylisted Unix socket rejection across platforms
- *(macos)* narrow deny_all outbound assertion to IP rules
- Scope crossterm to macOS, where the pty module uses it
- replace the cargo-machete job with cargo::unused_dependencies
- Keep macOS SandboxConfig::grants in static SBPL without issuing extensions
- Fall back to static SBPL for macOS initial read/exec grants refused EPERM
- *(linux)* avoid namespace pid collision in nested signal check
- *(linux)* skip a broker thread that ends while its table is read
- *(linux)* report why a broker thread's descriptor table cannot be read

## [0.10.1](https://github.com/May-Agent/heel/compare/heel-v0.10.0...heel-v0.10.1) - 2026-11-12

### Fixed

- *(linux)* close the broker's copy of an opened file before the caller resumes

### Other

- the release PR is never set to merge automatically

## [0.10.0](https://github.com/May-Agent/heel/compare/heel-v0.9.7...heel-v0.10.0) - 2026-11-11

### Added

- [**breaking**] ship the IPC client as heel-shim, embedded by the library

### Fixed

- *(linux)* serve the sandbox's files from descriptor tables of the broker's own

### Other

- approve the release PR's held runs instead of dispatching CI
- *(linux)* give the subreaper call its safety comment
- *(linux)* adopt the descendant the sandbox leaves behind
- *(linux)* record where a descendant is at each step of the drop
- leave the release PR's merge to a person
- make main the single trunk and report through CI result
- *(linux)* tolerate inherited descriptors and say where a lost descendant is
- lint Windows and aarch64 Linux on runners of their own target

## [0.9.7](https://github.com/May-Agent/heel/compare/heel-v0.9.6...heel-v0.9.7) - 2026-11-11

### Added

- *(ipc)* serve a router to processes that link IpcClient, with no heel binary

## [0.9.6](https://github.com/May-Agent/heel/compare/heel-v0.9.5...heel-v0.9.6) - 2026-11-11

### Fixed

- *(windows)* open the mount manager to the container for queries

### Other

- *(windows)* carry the probe report in the assertion only
- *(windows)* take canonicalize apart inside the sandbox

## [0.9.5](https://github.com/May-Agent/heel/compare/heel-v0.9.4...heel-v0.9.5) - 2026-11-10

### Added

- *(ipc)* write command shims from typed data with `heel shims`

## [0.9.4](https://github.com/May-Agent/heel/compare/heel-v0.9.3...heel-v0.9.4) - 2026-11-10

### Fixed

- answer a panicking IPC handler's request with an error instead of dropping the connection

## [0.9.3](https://github.com/May-Agent/heel/compare/heel-v0.9.2...heel-v0.9.3) - 2026-11-09

### Fixed

- retry the version check while a freshly written binary is busy

## [0.9.2](https://github.com/May-Agent/heel/compare/heel-v0.9.1...heel-v0.9.2) - 2026-11-09

### Fixed

- keep the per-user temp dir reachable so the xcrun shim finds its cache

## [0.9.1](https://github.com/May-Agent/heel/compare/heel-v0.9.0...heel-v0.9.1) - 2026-11-08

### Added

- *(sandbox)* host-access mode with the user's full access, keeping IPC and tracking

### Fixed

- *(sandbox)* wrap the Linux ruleset in Some outside host access

## [0.9.0](https://github.com/May-Agent/heel/compare/heel-v0.8.0...heel-v0.9.0) - 2026-11-06

### Fixed

- keep the PATH constant re-export unix-only
- *(sandbox)* [**breaking**] carry a verified heel binary in the configuration
- *(sandbox)* refuse a heel binary of another version
- *(ipc)* lead the request frame with a protocol version

## [0.8.0](https://github.com/May-Agent/heel/compare/heel-v0.7.4...heel-v0.8.0) - 2026-11-04

### Added

- [**breaking**] IPC requests carry the caller's working directory

### Fixed

- *(macos)* allow the trust evaluation agent in the sandbox profile

### Other

- drop the typos check
- Revert "ci: temporarily print macOS TLS trust state"
- Revert "ci: temporarily print sandbox denials for macOS TLS"
- temporarily print sandbox denials for macOS TLS
- temporarily print macOS TLS trust state
- attest release artifacts with build provenance
- point repository links at May-Agent/heel
- Merge origin/dev into feat/134-sandbox-attribution
- attribute processes to their sandbox on macOS

## [0.7.4](https://github.com/lexoliu/heel/compare/heel-v0.7.3...heel-v0.7.4) - 2026-11-02

### Other

- Allow file-map-executable for the executable working directory
- Add opt-in executable working directory
- float the macOS test job on macos-latest
- drop the x86_64-apple-darwin lane and float macOS jobs on latest
- run every macOS job on macOS 26
- build the arm64 macOS release asset on macos-15 from the release tag

## [0.7.3](https://github.com/lexoliu/heel/compare/heel-v0.7.2...heel-v0.7.3) - 2026-11-01

### Fixed

- *(macos)* anchor credential protection to the real home locations

## [0.7.2](https://github.com/lexoliu/heel/compare/heel-v0.7.1...heel-v0.7.2) - 2026-10-29

### Added

- supervise a sandboxed command's process tree on Linux

### Fixed

- tear supervisors down together and signal through pidfds
- reap every child and keep the sandbox's teardown inside the supervisor
- map HRESULT access denials before the read-only DACL fallback
- decide writable territory by file identity, not spelling
- never follow a link to honour a grant

### Other

- Merge remote-tracking branch 'origin/dev' into feat/129-supervise
- plant the Windows swap from the host
- report the parent's ACL when the Windows swap probe cannot enter it
- let the swap probe enter the parent it removes from
- let the swap probe list the parent it removes from

## [0.7.1](https://github.com/lexoliu/heel/compare/heel-v0.7.0...heel-v0.7.1) - 2026-10-29

### Fixed

- *(windows)* run a named identity's deny-all sandboxes under a profile that is never loopback-exempt

## [0.7.0](https://github.com/lexoliu/heel/compare/heel-v0.6.0...heel-v0.7.0) - 2026-10-29

### Added

- [**breaking**] report the broker's host preconditions as typed errors

## [0.6.0](https://github.com/lexoliu/heel/compare/heel-v0.5.1...heel-v0.6.0) - 2026-10-29

### Added

- deny credential reads and persistence writes on Linux through a seccomp broker

### Fixed

- *(test)* number O_TMPFILE per architecture and allow Linux interface names in typos
- *(windows)* honour filesystem_strict and refuse writable_file_system

### Other

- Merge remote-tracking branch 'origin/dev' into feat/106-credential-read-policy
- skip the build and audit jobs on a version-only diff

## [0.5.1](https://github.com/lexoliu/heel/compare/heel-v0.5.0...heel-v0.5.1) - 2026-10-22

### Added

- *(windows)* stable AppContainer identity with persistent grants ([#91](https://github.com/lexoliu/heel/pull/91))

### Fixed

- *(windows)* serialize concurrent opens of one named profile across processes
- *(windows)* keep auto-inheritance on this-object ACL writes
- *(windows)* keep AppContainer temp paths in profile ([#89](https://github.com/lexoliu/heel/pull/89))
- *(windows)* respect AppContainer ACE trustees ([#90](https://github.com/lexoliu/heel/pull/90))
- *(windows)* serialize ACL updates ([#69](https://github.com/lexoliu/heel/pull/69))
- *(windows)* name the PATH and PATHEXT an unresolvable program was searched with
- *(windows)* honor env_passthroughs and match PATH without case

### Other

- *(windows)* share the inherited-ACE test helper ([#91](https://github.com/lexoliu/heel/pull/91))
- *(windows)* make persistent-grant ACL fixtures auto-inherited ([#91](https://github.com/lexoliu/heel/pull/91))
- compare macOS profile paths canonically ([#91](https://github.com/lexoliu/heel/pull/91))
- *(windows)* build the auto-inherited directory the ACL test needs ([#95](https://github.com/lexoliu/heel/pull/95))
- Merge pull request #94 from lexoliu/fix/89-container-temp
- let typos skip SDDL entries
- *(windows)* share one environment-name matcher across launch and PATH selection

## [0.5.0](https://github.com/lexoliu/heel/compare/heel-v0.4.2...heel-v0.5.0) - 2026-10-18

### Fixed

- *(windows)* decide a grant by the container's effective rights, not the path
- *(windows)* skip system directories and remove grant entries on drop

### Other

- [**breaking**] update the IpcCommand example for fallible handlers ([#80](https://github.com/lexoliu/heel/pull/80))
- let commands take argv verbatim and make handlers fallible ([#78](https://github.com/lexoliu/heel/pull/78))
- *(windows)* strip the Program Files child's inheritance before writing its probe
- *(windows)* prove readability by reading a file, not with dir
- *(windows)* list ACLs with icacls in failure messages

## [0.4.2](https://github.com/lexoliu/heel/compare/heel-v0.4.1...heel-v0.4.2) - 2026-10-16

### Other

- End heel ipc quietly when its reader closes the pipe

## [0.4.1](https://github.com/lexoliu/heel/compare/heel-v0.4.0...heel-v0.4.1) - 2026-10-12

### Fixed

- heel no longer requires exactly `http` 1.3.1, which forced every consumer's lockfile down to that version.
- Release assets are optimized builds, and Windows ARM64 (`aarch64-pc-windows-msvc`) now has one.

## [0.4.0](https://github.com/lexoliu/heel/compare/heel-v0.3.1...heel-v0.4.0) - 2026-10-12

### Breaking

- `SandboxConfigBuilder` has a second type parameter for its IPC route. `ipc()` returns the builder in the configured state, so `builder = builder.ipc(router)` no longer compiles; bind the result to a new variable instead. Configuring both a local router and an external endpoint is a compile error.
- `DEFAULT_SANDBOX_PATH` exists only on Unix. Use `default_sandbox_path()`, which also covers Windows.

### Added

- `SandboxConfigBuilder::external_ipc` and `TcpIpcEndpoint`: the sandbox's IPC commands reach one TCP endpoint on the host. heel relays to it from outside the sandbox, so the sandboxed process gets no TCP access.
- `IpcRequest`, `IpcResponse` and `default_sandbox_path` are public.

### Fixed

- Windows 11 ARM64: sandboxes without network access failed to launch with `ERROR_INVALID_PARAMETER`.
- Windows: IPC commands were written as shell scripts, which native Windows programs cannot run. They are now `.exe` entrypoints found through the sandbox `PATH`.
- Windows: a child joins its job object, with the memory limit and priority already applied, at creation rather than after it has started.
- Windows: `StdioConfig::Inherit` passes the parent's standard handles to the child.
- Windows: reading an access control list no longer fails when the descriptor changes during the read.
- Sandbox creation no longer blocks async executor threads.
- The IPC server is stopped once on drop instead of twice.

### Removed

- The `rappct` dependency. The Windows backend calls Win32 directly.

## [0.3.1](https://github.com/lexoliu/heel/compare/heel-v0.3.0...heel-v0.3.1) - 2026-10-11

### Fixed

- retain IPC commands with explicit PATH
- *(windows)* let one ACL write cover a granted tree ([#46](https://github.com/lexoliu/heel/pull/46))
- *(windows)* reach the pipe list through a WRITE_DAC client
- *(windows)* grant the pipe through its object name
- *(windows)* wrap the descriptor out-parameter in Some
- *(windows)* open the IPC pipe to the container
- *(windows)* let a write grant rename and remove what it wrote
- *(windows)* open the null device to the container so children can spawn ([#43](https://github.com/lexoliu/heel/pull/43))
- *(windows)* grant ACLs through verbatim paths past MAX_PATH ([#42](https://github.com/lexoliu/heel/pull/42))
- *(windows)* open the existing contents of granted directories to the container ([#41](https://github.com/lexoliu/heel/pull/41))
- *(network)* write audit records before the connection proceeds ([#39](https://github.com/lexoliu/heel/pull/39))
- *(windows)* make Sandbox/Child Send+Sync again ([#36](https://github.com/lexoliu/heel/pull/36))

### Other

- Make a nice level relative to the host
- Add scheduling priority for sandboxed processes
- run the workflow once per pull request commit ([#47](https://github.com/lexoliu/heel/pull/47))
- *(windows)* probe each filesystem operation from inside the container
- *(windows)* dump the container view of the grant on denial
- *(windows)* name the operation a write grant denies
- track crate-ci/typos by its v1 tag ([#40](https://github.com/lexoliu/heel/pull/40))
- run tests with cargo nextest ([#37](https://github.com/lexoliu/heel/pull/37))

## [0.3.0](https://github.com/lexoliu/heel/compare/heel-v0.2.0...heel-v0.3.0) - 2026-09-13

### Other

- Gate fix + Windows which fix ([#32](https://github.com/lexoliu/heel/pull/32))
- Release heel 0.3.0 ([#27](https://github.com/lexoliu/heel/pull/27))

## [0.2.0](https://github.com/lexoliu/heel/compare/heel-v0.1.1...heel-v0.2.0) - 2026-08-26

### Added

- *(workdir)* expose random_in for hosts that own their sandbox roots
- *(ipc)* [**breaking**] take command name and argument shape from the value, not the type
- *(macos)* allow sandboxed processes to bind loopback ports
- *(network)* record policy decisions in a rolling audit log

### Fixed

- *(linux)* refuse clone3 with ENOSYS so sandboxed code can use threads
- *(spelling)* correct the spellings the typos lint rejects
- *(linux)* stop granting execute where the sandbox can write
- *(ipc)* short-circuit help flags before stdin capture
- *(platform)* kill the whole sandboxed process group
- *(network)* strip hop-by-hop headers and close CONNECT tunnels

### Other

- Merge pull request #12 from lexoliu/release-0.2.0
- allow CI to be started by hand
- *(sandbox)* compile the sandbox tests only where a backend exists
- *(cli)* carry pass-through errors in tuple variants
- [**breaking**] rework the sandbox core, IPC transport and enforcement rules
- use supported intel macOS release runner

## [0.1.1](https://github.com/lexoliu/heel/compare/heel-v0.1.0...heel-v0.1.1) - 2026-03-30

### Other

- always evaluate release asset upload gate
- allow release backfill dispatch to resolve tag
- add release asset backfill dispatch
- upload release assets from release workflow

## [0.1.0](https://github.com/lexoliu/heel/compare/heel-v0.0.1...heel-v0.1.0) - 2026-03-25

### Added

- enhance IPC command handling and add TTY write access configuration
- enhance IPC wrapper generation and argument handling

### Fixed

- *(ci)* handle unsupported platforms and fix windows build
- *(ci)* update ubuntu runner to 24.04 and improve debug logging
- resolve clippy warnings and unused dependency checks

### Other

- Unify heel library and CLI crate
- Use smol in async policy tests
- Integrate IPC into heel CLI
- Update workspace metadata for integrated IPC
- Add release asset publishing workflow
- Support TCP IPC and refine IPC wrappers
- Refactor isolation tiers: implement Strict, Default, Permissive presets
- *(ipc)* use stdin wrapper for IPC and update sandbox logic
- add typos config to ignore ANE acronym
- modernize workflows and add system check
- Simplify seccomp syscall blocking
- Add context to Linux pre_exec errors
- Add README and expand documentation for CLAUDE.md
- Log Linux pre_exec failures
- Handle DenyAll network without Landlock net
- Fix Landlock non-exhaustive match
- Improve Linux sandbox error propagation
- Fix Linux sandbox pre_exec
- Fix Landlock strict paths iteration
- Fix Landlock strict path allowlist type
- Tighten strict filesystem mode and add macOS CI
- Build Landlock/Seccomp inside pre_exec to avoid fd inheritance issues
- Test raw execution without any sandbox
- Add detailed Landlock error output
- Test with empty pre_exec hook
- Add Node.js binding with NAPI-RS
- Test with Landlock only (no Seccomp)
- Temporarily disable sandbox to test basic spawn
- Add debug output to pre_exec to trace sandbox application
- Add execute permission to system binary paths in Landlock rules
- Fix seccomp always-block rules using MaskedEq(0) trick
- Fix seccomp rule construction for "always block" syscalls
- Fix seccomp filter: swap mismatch/match actions for default-allow policy
- Gate pty module for macOS only
- Fix GitHub Actions workflow: use correct rust-toolchain action
- Merge Linux sandbox implementation (Landlock + Seccomp)
- Implement Linux sandbox with Landlock + Seccomp
- Add type-safe IPC for sandboxed process communication
- Update CLAUDE.md
- Rename to heel
- Rewrite NetworkProxy with hyper and executor-core
- Restrict network to proxy port only and add Homebrew access
- Integrate NetworkProxy and always route traffic through proxy
- Update words list
- Add GPU, NPU, and hardware access configuration
- Add automatic cleanup on Sandbox drop
- Add WorkingDir with random name generation and rename error types
- Add composable SecurityConfig for configurable sandbox protections
- Improve sandbox security with deny-list approach
- Replace writeln! macros with askama compile-time templates
- Add network proxy for async callback-based filtering
- Add Python venv management and integration
- initial commit
