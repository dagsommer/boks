# Release notes

What has shipped, newest first.

**Nothing has been released yet.** There are no tags and no published binaries. Everything
below describes the state of `main`, and the section headed *Before 0.1.0* is the
hand-written entry that stands in for a history from before the first tag.

<!--
  Contributors: how an entry gets here.

  From 0.1.1 onward each entry is generated from the conventional commits since the previous
  tag:

      make release-notes TAG=v0.1.1                  # print it, and read it
      make release-notes TAG=v0.1.1 INSERT=--insert  # write it into this file

  feat:, fix:, docs: and test: are bucketed; everything else keeps its subject verbatim under
  "Other changes", so no commit is ever dropped for failing to match a regular expression.
  Merge commits are skipped, because a merge's subject describes a branch whose commits are
  already listed. The generated text is a first draft, and editing the prose is expected —
  what must not change is a claim.

  "Before 0.1.0" is written by hand, once, and that is deliberate. The 157 commits leading up
  to it are mostly prefixed, but with this project's own vocabulary — cli:, policy:,
  enforce:, ports: beside feat: and fix: — and the merges are prose. Run over that range the
  generator produces a list that is complete and unreadable, so it is not run over that
  range.

  Cutting a release, in full, is documented at the top of scripts/release-notes.sh. The
  short version: move ImageTag in internal/agent/agent.go, which is the one place the
  version is spelled and which .github/workflows/images.yml refuses to publish against a
  mismatched tag; make check && make docs; generate the notes; read them; commit; tag.
-->

<!-- release-notes: generated entries are inserted directly below this line -->

## v0.2.3 — 2026-12-29

[Commits](https://github.com/dagsommer/boks/compare/v0.2.2...v0.2.3), 2 of them.

### Fixed

- Windows: no sandbox booted on some machines. The `mkfs.ext4.exe` we ship leaves the writable-layer image shorter than the filesystem it formatted, and the guest refused the mount (`bad geometry: block count … exceeds size of device`). The containerd build now extends the image back to its size after formatting. Not yet confirmed on the machine that found it.
- `boks doctor` starts the managed containerd the way `boks run` does, so a fresh install is no longer told "containerd unreachable" with exit code 1 before anything has tried to start it.

## v0.2.2 — 2026-12-29

[Commits](https://github.com/dagsommer/boks/compare/v0.2.1...v0.2.2), 1 of them.

### Added

- paste images into Claude Code and Copilot CLI: `--clipboard-image` (or `BOKS_CLIPBOARD_IMAGE=1`) lets a sandbox read the PNG on the host clipboard through the proxy. Off by default; while it is on, any process in the sandbox can read that image. Needs the 0.2.2 images.

## v0.2.1 — 2026-11-23

[Commits](https://github.com/dagsommer/boks/compare/v0.2.0...v0.2.1), 8 of them.

### Added

- setup.install command may be an argument list, run without a shell
- close upstream connections whose peer stops acknowledging (~30s)
- a destination ending in a slash is a directory, created if missing
- refuse a sandbox name that differs from another only in case; docs: sbx v0.53.0 catch-up
- set-custom, custom secrets swapped by placeholder, as in sbx

### Fixed

- write a refreshed login back to the host's copy
- HTTP rule paths and query names/values ignore case, as in sbx 0.53

### Tests

- skip Unix-only expectations on Windows (modes, /bin/sh)

## v0.2.0 — 2026-11-05

[Commits](https://github.com/dagsommer/boks/compare/v0.1.40...v0.2.0), 43 of them.

### Added

- a Scoop bucket for Windows, in this repository
- run --workdir, exec exits 125 when it cannot run, ports -p
- the user approves a kit's credentials before they are used
- proxyManaged credentials put a stand-in in the guest's environment
- a SANDBOX summary on first run, and one download bar on a terminal
- `boks run git+ssh://…#dir=kit .` takes the kit in the agent's place
- PATH:TARGET[:ro] mounts a workspace at a chosen guest path
- setup.install, setup.files and setup.startup run in the guest
- files/home and files/workspace are copied into the guest
- boks reset removes every sandbox, its network and the stored credentials
- credential file templates can use .ScopesJSON
- run/create --no-input and run --no-progress
- ports and volumes are applied when the sandbox is created
- secret set --value-stdin
- oauth credentials apply to the login stored under the service name
- compose stacked kits, follow extends and mixins, and plan their execution
- repeatable --kit, per-kit credential approval, and boks kit inspect [--resolved]
- record a sandbox's kits, and apply a reloaded kit's setup on start and exec
- on a terminal, print sbx's IMAGE / Created / starting lines
- the credential approval prompt uses sbx's wording and numbered choices
- a symlink leaving the destination is skipped with a warning, not a failed copy
- keep each install step's output in the guest at /var/log/sbx-kits/<kit>/install-<n>.log
- the dashboard's model, rendering and data-source contract
- bare boks on a terminal, and boks tui, show the dashboard

### Fixed

- never write through a symlink a sandbox planted
- a sandbox restarted by start, exec or a kit-less run keeps its kit
- boks create --kit registers a kind: sandbox kit's agent, and applies the kit
- a kit OAuth credential with passthrough is skipped with a warning, not a failed run
- an empty --sandbox or --profile is refused instead of widening the rule to every sandbox
- a session that fails at once holds the screen; narrow terminals reach the network view

### Documentation

- oauth credentials and credentialFile are applied
- stacking, extends and mixins, and what the design left open
- slice 5 describes the approval gate that was built, not an allowedDomains store
- a sandbox remembers its kits; create --kit parity
- record what was verified in a real guest
- HTTP policy rules in the parity matrix and the security model
- 502 on a failed upstream already exists; split-horizon DNS and connection reuse do not
- the dashboard — usage section, CLI reference, and what it matches of sbx's

### Tests

- the short-value preview test looks at its own line only
- import pflag in the empty-scope test

### Other changes

- policy: HTTP rules — method, path glob and query selectors
- proxy: judge requests against HTTP policy rules
- cli: --method, --path and --query on policy allow/deny/rm; HTTP-aware check, ls --wide/--json, log

## Before 0.1.0

The state `main` reached before the first tag. Written by hand, and phrased the way the
things in it were measured.

### The sandbox

A sandbox is a microVM, and that was established rather than assumed: on a real run the guest
reported its own Linux kernel while the host ran Darwin, with its own `boot_id`, an uptime of
hundredths of a second against the host's weeks, and vCPU and memory counts matching the
flags rather than the host's hardware. The procedure and the full evidence are in
[Verification](verification.md).

The lifecycle is complete — `run`, `create`, `ls`, `inspect`, `start`, `stop`, `exec`, `rm`,
`cp` — and sandboxes persist until removed. Files written inside one survive `stop`/`start`,
confirmed behind a real microVM where `start` boots a *new* VM over the same writable
snapshot. Cleanup leaves no containers, tasks, shim processes or mounts behind, including
after Ctrl-C.

Workspaces are shared at their exact host path. Writes reach the host, `:ro` is honoured,
directories above the workspace are not exposed, and a symlink pointing at `/etc` or
`~/.ssh` resolves inside the guest rather than on the host.

### The network

Each sandbox gets a virtual NIC whose far end is a userspace network stack in a Boks process,
with a filtering proxy inside that virtual network. The stack judges every TCP connection the
guest opens, by address and port, before dialling; UDP and ICMP are dropped; DNS is mediated
by the sandbox's own resolver.

This is the part of the project with the most interesting history, and it is worth reading in
the order it happened. It was **measured broken on 2026-08-12**: a denied host answered
normally and a raw TLS handshake reached the real origin, because a guest that ignored the
proxy was unfiltered. It was **measured fixed against a real guest on 2026-08-13**: with every
proxy variable unset, a denied address is refused before anything is dialled while a permitted
one connects end to end.

`--net none` gives a sandbox no network at all, which is the strongest containment Boks
offers and the only one whose enforcement does not depend on code that has met a real guest
recently.

Policy is durable state rather than an argument to a run. Rules survive the command that
wrote them, apply globally or to one sandbox, and resolve under one rule: a deny in any scope
beats an allow in any scope.

### Ports

`boks run -p 3000` publishes a sandbox port on the host, and `boks ports` changes a sandbox
that is already running — the case a dev server actually needs. Bound to loopback, never
`0.0.0.0`. TCP only. The datapath is exercised end to end against a *simulated* guest; a real
VM reaching it through libkrun's virtio-net device has not been tried.

### Credentials

The real value never enters the sandbox: the guest holds a placeholder shaped like a real key
and the host proxy swaps it for the credential on requests to the named hosts and no others.
Those hosts, and only those, have their TLS terminated, which every run says out loud the
first time a sandbox meets each one.

Eleven services are known by name, of which nine carry a rule; the two that do not say so,
because a guessed header fails in a way you cannot diagnose. Each agent brings the
destinations its CLI cannot work without as an ordinary allow layer, so `boks run claude`
works under the deny-by-default preset without anyone reading a hostname out of a log.
Telemetry endpoints are not in any of them.

### Agents and images

Ten agents; nine resolve to a published multi-arch image built from a shared Debian base plus
one thin layer each. `kiro` is registered without an image and needs an explicit
`--template`. **Only the base image has run inside a microVM** — the agent layers were
exercised with `docker run`, which establishes that each CLI is installed and starts, and
nothing about isolation.

### Platforms

All three supported platforms have now run a sandbox end to end against a real guest.

**macOS on Apple silicon** is the most thoroughly measured, and where the VM boundary and the
network policy were first established. **Windows 11 on x64** runs a sandbox natively through
the Windows Hypervisor Platform from an ordinary unelevated terminal, with policy enforced,
workspace write-through in both directions, persistence across `stop`, eight-vCPU SMP and
clean teardown — all on 2026-08-15, and all on a single machine; there is no Windows arm64
build. **Linux** was verified for the first time on 2026-08-15, in WSL2 on Ubuntu 26.04, with
25 of 26 checks passing; that run was not on bare metal, and creating a sandbox on Linux still
needs more privilege than an ordinary user has.

The shim also turned out to need containerd 2.3 or later rather than the 2.2 previously
documented: a 2.2 daemon cannot decode its bootstrap parameters and fails at task start.

### Known at the time of writing

The gaps are on the [Roadmap](roadmap.md) rather than repeated here. The two most likely to
reach you: a crashed network supervisor leaves a running sandbox with no network until it is
restarted, and a hostname-only rule does not authorise a raw connection to the address that
hostname resolves to.
