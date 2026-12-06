# Working in codefly-dev/sdk-go

`github.com/codefly-dev/sdk-go` (Go 1.27) is the Go SDK a *product service*
imports. It owns the boundary between product code and the Codefly runtime:
resolving endpoints, configuration, secrets, fixtures and runtime-injected
values, plus workload TLS and Work Context signing/verification.

It does **not** own: the resource model, the proto schema or the environment
variable encoding itself — those are `codefly-dev/core`, which this module
depends on. It does not own the `codefly` CLI, any agent implementation, or the
services that import it. The one thing it exists to guarantee is that **product
code never spells a Codefly carrier**. Every `os.Getenv("CODEFLY__…")` in this
repo is deliberate and encapsulated; a new one anywhere else is the bug.

## How you build here

Governed by the handbook's [development contract](https://github.com/obin-ai/handbook/blob/main/getting-started/development.md);
read it before the first change. In short:

1. What a person exercises is a composed service started by `codefly run
   service`, never a hand-written server or a launcher.
2. Code generated from a contract comes from `codefly generate`.
3. Never hardcode an address, port, DSN, credential or host name; the SDK and
   the CLI resolve each one.
4. Local first, from the lowest level, and no pull request until the change is
   validated on an environment.
5. No test starts a Kubernetes cluster.

## How to behave

Fleet standard — [handbook#68](https://github.com/obin-ai/handbook/issues/68).
This is a *library*: its defects show up in someone else's service.

- **Prove reuse before you build**, and **build the simplest thing that works**;
  in full in [the handbook](https://github.com/obin-ai/handbook/blob/main/AGENTS.md).
- **A gap in the tooling is a bug in the tooling — never a reason to reach
  around it.** When a service cannot get a value out of the SDK, the answer is an
  accessor added here, or a capability fixed in whichever tool owns it, named in
  the PR — never a hand-written env var in the consumer, not "just this once".
- **Never hack. Provide the best fix, even when it spans repos.** The fix living
  in `codefly-dev/core` or `codefly-dev/cli` is not a reason to work around it
  here. Open the PR there and consume the reviewed result. When it genuinely
  cannot be fixed now, the deliverable is a precise issue against that owner
  plus an explicitly labelled stopgap — never an unlabelled one.
- **Classify every change that makes something work**, in the PR body: a *fix*
  at the place that owns the behaviour, or a *hack* — which does not become a fix
  by working, by being small, by being local, or by the fix belonging elsewhere.
- **Never hardcode what the system resolves.** This module is the resolution:
  addresses from `codefly.For(ctx)…ResolveNetworkInstance()`, configuration and
  secrets from the `For` accessors, runtime values from `codefly.RuntimeValue`.
- **Diagnose, do not pattern-match.** "It started working when I set X" is not a
  diagnosis — set X back and confirm it breaks, and check an error's claim.
- **Say what you did not verify.** A unit run is not a service booting against a
  real runtime; if you could not exercise something, the PR says so.

## Build and test

Two modules, both Go 1.27.4. Derived from `.github/workflows/go.yml`, which runs
every job against the matrix `[".", "workcontext"]` except coverage.

```bash
go test ./...                                             # the suite
CODEFLY_TEST_POSTGRES_DSN=postgres://… go test ./receipts/...  # the receipts store
go test -race ./...                                       # CI runs this separately
go mod tidy && git diff --exit-code -- go.mod go.sum      # module consistency
golangci-lint run                                         # v2.14.0, config .golangci.yaml
go run ./cmd/netguard                                     # generated service clients and SDK networking in source and tests; reviewed exceptions in scripts/networking.allow
go test ./... -coverprofile=cover.out -covermode=atomic -coverpkg=./...
```

In `scripts/networking.allow`, the path of a `transport` entry matches one file exactly. Brackets in route directories such as `[id]` are literal. Other entry classes accept path globs.

The receipts store's tests **skip** without `CODEFLY_TEST_POSTGRES_DSN`, and a
skipped test is green. CI's `coverage` and `race` jobs run a Postgres service
and set it; a local run that does not is not the gate.

Run each of those a second time from `workcontext/` — it is a separate module
with its own `go.mod` and `go.sum`, so nothing at the root covers it. Lint finds
the root `.golangci.yaml` by walking up, so it needs no config of its own.

Coverage gates differ by module and are not interchangeable — root
`.testcoverage.yaml`, `workcontext` an `awk` on the **module total** in `go.yml`.
The `dual-module-change` skill has the table and the command.

## Where things live

| Path | Owns |
| --- | --- |
| `codefly.go` | `Init`, the immutable env snapshot, `Inject*`, process-level accessors |
| `for.go` | the `For(ctx)` query: endpoints, configuration, secrets, workspace values |
| `authority.go` | authority-bearing values, read once at boot; a drift is refused, never reloaded |
| `runtime_value.go` | `RuntimeValue`, for values the runtime injects directly |
| `runtime_environment_file.go` | loading a runtime-written env file |
| `fixture/` | the selected fixture, and resolving its principals by role |
| `tls.go` | workload leaf certificates, reloaded on rotation |
| `receipts/` | effect receipts: the store, the digest, the replay/conflict interceptor |
| `receipts/grpctransport/`, `receipts/connecttransport/` | the two transport adapters, split so neither drags the other's dependency in |
| `workcontext/` | **separate leaf module**: the mint-once client, the carriers, the cache partition, the stream guard, and typed access to core's one implementation. Its own `AGENTS.md` holds what the two gates refuse |
| `workcontext/grpctransport/` | the gRPC carrier, so a consumer that makes no gRPC call never compiles grpc |

`workcontext` mints nothing and verifies nothing: `core/workcontext` is the only
implementation of the capability, reached through typed access; a new dependency is a design change (skill below).

## Rules that bite

- **Each module's go.mod owns its Core pin**, both on core's module-manifest
  protocol (codefly-dev/core#812). Visibility is exactly `private`/`internal`/
  `public`; `external` is a location, read through `Endpoint.External()`; never
  recreate removed names. Keep the calling module apart from the queried producer:
  core's `SelectEndpointForReference` selects, `Init` pins that consumer once, and
  resolution refuses identity drift.
- **A deployed process has no workspace, so its carriers are authoritative.**
  The builder image ships the binary alone, including in local Kubernetes pods.
  In any environment with no workspace on disk, `ResolveNetworkInstance` reads
  the carrier keyed by the query's canonical identity and refuses only absence
  (`ErrEndpointCarrierAbsent`) or a malformed value: the composition judged
  eligibility at render and the mesh enforces it. With a workspace, selection
  comes first in every environment. No flag decides the path; the workspace's
  presence does. Native fallback requires a workspace, a `local` or unset environment and no injected naming scope (there, an endpoint the run did not deliver is refused: a `kind: external` dependency). A workspace that is not this process's composition counts as none
  (`internal/enclosing`, #66): with `CODEFLY__WORKSPACE` injected only that name
  counts, and another is never even loaded; it must also carry the queried
  module. With nothing injected, the workspace found is used as found. A
  workspace only the host can compose (it imports by release) counts as none too
  (`enclosing.HostComposed`). The host routes by the addresses in the module
  manifest it applied; this SDK has no delivered-endpoint reader.
- **`CODEFLY__` is spelled in this repo, nowhere else.** A consumer needing a
  value gets a typed accessor here; the prefix constant lives in
  `runtime_value.go` for that reason.
- **Env state is global and the snapshot is explicit.** `LoadEnvironmentVariables`
  rebuilds it; a test that sets a carrier and forgets the reload asserts against
  the previous snapshot and passes for the wrong reason. Tests are
  `package codefly_test` and use `t.Setenv`.
- **An empty injected value is absent** (an unset template variable; it must not
  shadow a fallback). An empty delivered *file*, and a name in both workspace
  namespaces, are refused instead ([README](README.md#workspace-values)).
- **The Work Context has exactly one implementation and it is not here.**
  `core/workcontext` signs, verifies, and answers the *structural* question
  through `Decode`. Nothing here may sign, check a signature, encode a
  capability **or decide what a capability is** — a local seal rule is a second
  implementation even when it signs nothing, and ours disagreed with core's own
  fixtures about which sentinel three refusals earn. **Four gates hold that, and
  all four read both modules**: a **deny-by-default import allowlist per
  module** and a **`go/types`-decided codec rule** (both via
  `x/tools/go/packages`), the syntactic AST gate, and
  `scripts/check-one-implementation.sh` over every published ref, which reads
  imports with `go/parser` because a regex cannot — `import "\x63rypto/ed25519"`
  compiles. The allowlist replaced a denylist of names that was behind by one
  entry every round for ten rounds, the last being `crypto/mldsa` signing a
  `WorkContextV1` that `encoding/json/v2` had encoded in the deleted format,
  with both gates green. `testdata` is walked and `import "C"` is refused.
  **Published TAGS cannot be fixed, only retracted**: nineteen of them carry the
  deleted implementation and `go.mod` retracts them.
  **`workcontext/AGENTS.md` is what each one refuses and why** — read it before
  touching that module, the gate, or the sweep.
- **An authority-bearing value is read once.** A principal, binding or audience
  comes from `ReadAuthority` at boot. `WorkspaceValue` answers from that pin for
  a pinned name, so a drift is an error rather than a reload — the process has
  already minted a credential sealed to the old value.
- **There is one way to get a verifier.** Core's verifier is not re-exported:
  every field of it has a usable zero value, so `NewVerifier` is the only
  constructor and `PinnedVerifier` the only type here that verifies. The
  endpoint, the fetch and the verifier are one operation — `KeySet` has one
  constructor and `NewVerifier` takes nothing else — so an admitted location and
  the keys in use are one fact. `AdmitEndpoint` is the one transport rule, for the
  key-set URL, the mint URL (`MintOptions.Transport`; nil keeps https only) and a
  consumer's own: plaintext reaches an in-cluster Service address only under
  `internal-transport/mesh-protected`, compared literally, loopback only locally; a
  failed read refuses, not absence; no refusal echoes a value. `scripts/security-posture.sh` re-audits.
- **A receipt is written inside the transaction that commits its effect.** A
  receipt written after the commit leaves a window where the effect exists and
  the receipt does not, and a recovery landing there reads "no receipt" for an
  effect that already happened. That is why `receipts.Record` takes a `Tx`.
- **Every published ref is held to these rules, not exempted from them.** A
  consumer can pin any branch, so the sweep covers every one rather than a
  `compat/*` name glob: measured, 22 of 25 remote branches still carried the
  deleted implementation, so retiring the three NAMED compat refs would have
  turned the gate green with 19 copies published. A line that cannot meet a
  rule is **retired** by the owner, never granted a period during which the
  rule is false here. A bullet forbidding the back-port of a breaking deletion
  used to live here; it is what kept the implementation alive on refs CI
  builds, so it is deleted.

## Procedures

Loaded on demand rather than carried here — `.claude/skills/`:

- `dual-module-change` — a change touches both modules, or `workcontext` alone,
  and you need the leaf-module contract and the per-module gates.
- `runtime-carrier-accessor` — a consumer needs a value it currently reads from
  the environment by hand, and the answer is a new accessor.

## Workflow

- Branch and PR; never commit to `main`. Conventional Commits for the title.
- The PR template asks for both classifications above; answer them there.
- `agentcontext_test.go` holds this file's length budget and each skill's
  frontmatter contract, under `go test ./...` — CI needs no workflow change.
- `TestQueryDoesNotExposeDefaultNetworkAPI` holds the deleted query API absent,
  including inert methods or fields. Legacy means delete, not deprecate.
- Keep this file under ~150 lines (hard cap 200). Push depth into a nested
  `AGENTS.md` beside what it describes, or into `.claude/skills/`.
- `CLAUDE.md` points here — one canonical source, and the PR that changes a process updates it.
