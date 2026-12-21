<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Pactum" />
</p>

<h1 align="center">Pactum</h1>

<p align="center">
  <em>pac·tum</em> · pact · <strong>The two plates</strong><br />
  <strong>We can run in Paris or Frankfurt. — Frankfurt, then.</strong><br />
  Intersect two policies, report every conflict by field and bind both approvals to one revision.
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-light.svg" width="840" height="176" alt="Pactum light header plate: The two plates — letterpress cream paper with blue and red overlapping brackets" />
  </picture>
</p>

<p align="center">
  <a href="https://pactum.fyi">Website</a> ·
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="#quickstart--working-commands">Quickstart</a> ·
  <a href="examples">Example Policies</a> ·
  <a href="#known-limitations">Limits</a> ·
  <a href="https://catena.fyi/#collection">Experiment · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena 1.0</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

> **We can run in Paris or Frankfurt.** *We can run in Frankfurt or Dublin.* **Frankfurt, then.** *One change. Our data has to stay in Dublin.* **Then we have no region in common.** Swap the speakers and the intersection stays identical; change a clause, and yesterday's signatures no longer apply.

> Experimental standalone first milestone of `github.com/WillBeebe/pactum` — a deterministic, offline two-party policy negotiation and cryptographic approval-binding engine for agent collaborations.

**No automatic execution:** `pactum` strictly computes policy intersections, field-specific conflicts, canonical SHA-256 digests, and Ed25519 approval/amendment verification. It never executes tools, invokes models, provisions infrastructure, or calls external APIs.

## Capabilities

- **Deterministic & commutative two-party intersection (`Negotiate`)**: Computes mutually feasible terms across five explicit policy domains and produces identical canonical JSON, `terms_digest`, `proposal_digest`, and conflict lists regardless of party argument order (`Negotiate(A, B) == Negotiate(B, A)`):
  1. **Tools (`tools`)**: Mutual `allowed` intersection (`A.allowed ∩ B.allowed`) and combined `required` union (`A.required ∪ B.required`). Fails with field-specific conflicts if the mutual allowlist is empty or if any required tool is disallowed by the peer.
  2. **Data Regions (`data_regions`)**: Mutual intersection (`A.data_regions ∩ B.data_regions`). Fails on empty intersection.
  3. **Budget Range (`budget`)**: Exact 3-letter ISO currency match and integer minor-unit range intersection (`[max(min_a, min_b) .. min(max_a, max_b)]`). Integer cents avoid floating-point rounding nondeterminism.
  4. **Completion Window (`completion_window`)**: Strict RFC3339/RFC3339Nano timestamps normalized to canonical UTC `RFC3339Nano` (preserving sub-second precision rather than rounding backward), overlapping calendar window intersection (`[max(earliest_a, earliest_b) .. min(latest_a, latest_b)]`), duration intersection, verification that the overlapping window span accommodates the agreed `min_duration_seconds`, and clamping of `max_duration_seconds` to the overlapping span.
  5. **Review Requirements (`review`)**: Reviewer count intersection (`[max(min_a, min_b) .. min(max_a, max_b)]`), boolean lattice join (`require_independent_witness` and `require_human_approval` use logical OR, lifting effective `min_reviewers` to at least `1` when either gate is active), and review mode set intersection/requirements check.
- **Strict rejection of misleading missing values and ambiguous JSON**: Rejects invalid UTF-8, exact or case-variant duplicate JSON keys (e.g., `REQUIRE_INDEPENDENT_WITNESS` overriding `require_independent_witness`), non-exact/unknown schema field names recursively, trailing JSON tokens, and omitted or `null` required fields across both policies and signed proposals/approvals/agreements.
- **Safe key generation & cryptographic approval binding**:
  - `pactum keygen` refuses identical/aliased `--priv-out`/`--pub-out` paths, refuses pre-existing files and symlinks (`Lstat` + atomic `O_CREATE|O_EXCL`), writes private key material exclusively with mode `0600`, and cleans up newly created files on failure.
  - Each party signs an Ed25519 `Approval` bound to domain-separated canonical bytes covering `(party_id, revision, terms_digest, predecessor_digest, proposal_digest, approved_at, public_key)` with UTC `RFC3339Nano` precision preserved on `approved_at`.
  - `BindApprovals` verifies both parties' signatures against caller-pinned public keys and computes a tamper-evident `agreement_digest` covering the terms and both sorted approvals.
  - Amendments (`revision = prev.Revision + 1`, `predecessor_digest = prev.AgreementDigest`) chain cryptographically. `VerifyAgreement`, `VerifyAmendmentAgainstCurrent`, and `VerifyChain` detect tampered terms, key substitution, approval replay (even when reverting to earlier terms), party swaps, skipped revisions, and stale amendments targeting superseded revisions.

## Quickstart & Working Commands

Requires Go 1.26+ (standard library only; zero external dependencies; runs 100% offline).

### 1. Offline Legatus Demo (`agent-report/v1`)

Runs an offline, deterministic demonstration (initial negotiation, commutativity check, dual Ed25519 approvals, revision-2 amendment chain, conflict detection, stale amendment rejection, and missing-value rejection) and prints **exactly one** `agent-report/v1` JSON object to stdout:

```bash
go run ./cmd/pactum demo
```

### 2. Negotiate Real Policy Files

Feasible negotiation (exits `0`):

```bash
go run ./cmd/pactum negotiate \
  --policy-a examples/policy_acme.json \
  --policy-b examples/policy_nova.json
```

Infeasible negotiation with field-specific conflicts (exits `3`, emits structured conflicts JSON on stdout):

```bash
go run ./cmd/pactum negotiate \
  --policy-a examples/policy_acme.json \
  --policy-b examples/policy_conflict.json
```

### 3. Full Real-File Approval, Binding, Amendment & Chain Verification Flow

```bash
WORK=$(mktemp -d)

# Generate Ed25519 keypairs for both parties
go run ./cmd/pactum keygen --party acme-requester --priv-out "$WORK/acme.priv.json" --pub-out "$WORK/acme.pub.json"
go run ./cmd/pactum keygen --party nova-executor  --priv-out "$WORK/nova.priv.json" --pub-out "$WORK/nova.pub.json"

# Negotiate revision 1
go run ./cmd/pactum negotiate \
  --policy-a examples/policy_acme.json \
  --policy-b examples/policy_nova.json \
  --out "$WORK/proposal_v1.json"

# Both parties sign the exact terms_digest and proposal_digest
go run ./cmd/pactum approve --proposal "$WORK/proposal_v1.json" --key "$WORK/acme.priv.json" --out "$WORK/acme_v1.approval.json"
go run ./cmd/pactum approve --proposal "$WORK/proposal_v1.json" --key "$WORK/nova.priv.json" --out "$WORK/nova_v1.approval.json"

# Bind and verify finalized Agreement v1 against pinned public keys
go run ./cmd/pactum bind \
  --proposal "$WORK/proposal_v1.json" \
  --approval-a "$WORK/acme_v1.approval.json" \
  --approval-b "$WORK/nova_v1.approval.json" \
  --pub "$WORK/acme.pub.json" --pub "$WORK/nova.pub.json" \
  --out "$WORK/agreement_v1.json"

go run ./cmd/pactum verify \
  --agreement "$WORK/agreement_v1.json" \
  --pub "$WORK/acme.pub.json" --pub "$WORK/nova.pub.json"

# Negotiate, approve, and bind revision-2 amendment chained to Agreement v1
go run ./cmd/pactum negotiate \
  --policy-a examples/policy_acme.json \
  --policy-b examples/policy_nova_amendment.json \
  --predecessor "$WORK/agreement_v1.json" \
  --pub "$WORK/acme.pub.json" --pub "$WORK/nova.pub.json" \
  --out "$WORK/proposal_v2.json"

go run ./cmd/pactum approve --proposal "$WORK/proposal_v2.json" --key "$WORK/acme.priv.json" --out "$WORK/acme_v2.approval.json"
go run ./cmd/pactum approve --proposal "$WORK/proposal_v2.json" --key "$WORK/nova.priv.json" --out "$WORK/nova_v2.approval.json"

go run ./cmd/pactum bind \
  --proposal "$WORK/proposal_v2.json" \
  --approval-a "$WORK/acme_v2.approval.json" \
  --approval-b "$WORK/nova_v2.approval.json" \
  --predecessor "$WORK/agreement_v1.json" \
  --pub "$WORK/acme.pub.json" --pub "$WORK/nova.pub.json" \
  --out "$WORK/agreement_v2.json"

# Verify the complete amendment chain [v1 -> v2]
go run ./cmd/pactum verify-chain \
  --pub "$WORK/acme.pub.json" --pub "$WORK/nova.pub.json" \
  "$WORK/agreement_v1.json" "$WORK/agreement_v2.json"

rm -rf "$WORK"
```

### 4. Test & Vet

```bash
go test -v ./...
go vet ./...
```

## CLI Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success (feasible negotiation, valid agreement/chain, or `demo` status `ok`) |
| `1` | Policy validation failure, signature/digest failure, stale amendment, or file I/O error |
| `2` | CLI usage error (unknown subcommand, missing required flags, unexpected arguments) |
| `3` | Infeasible policy negotiation (both policies are valid, but field-specific conflicts exist; JSON emitted on stdout) |

## Known Limitations

- **Two-party only**: This milestone models strictly two parties (`len(Parties) == 2`). N-party group negotiation and quorum policy intersections are not implemented yet.
- **Crisp constraint intersection only**: Negotiation computes exact feasible intersections and reports conflicts; it does not rank preferences, solve weighted utility tradeoffs, or conduct multi-round automated counter-offer bargaining.
- **No runtime enforcement or execution**: `pactum` produces verified policy agreements and digests, but does not enforce tool sandboxes, budget metering, data-residency routing, or completion deadlines at runtime.
- **Local pinned keys only**: Public keys are pinned explicitly via `--pub` or `--keyring` JSON files. Key rotation, revocation lists, hardware-backed KMS/HSM signers, and key-expiry checks are not yet implemented.
- **Go canonical JSON**: Canonical digests use Go's deterministic `encoding/json` serialization over sorted structs/slices with integer-only quantities rather than a cross-language RFC 8785 (JCS) canonicalizer.
- **No built-in network transport**: Policy and approval files are exchanged out-of-band on the local filesystem.

## Integration Roadmap (Nexum / Comlink / Nectere)

None of the integrations below are active in this standalone milestone; they represent planned next milestones:

1. **Nexum (`github.com/WillBeebe/nexum/v3`)**:
   - Bind `pactum` `agreement_digest` and `terms_digest` into Nexum `TaskLease` constraints and `EvidenceManifest` headers so workers and independent witnesses can verify execution scope against the mutually signed agreement.
   - Map `review.min_reviewers`, `require_independent_witness`, and `required_modes` directly onto Nexum witness assignment and separation-of-duties (`CausalSoDGraph`) rules.
   - Adopt Nexum's canonical signing/identity primitives once shared across modules so key pinning is unified rather than duplicated.
2. **Comlink (Cross-Host Agent Federation)**:
   - Transport `Policy`, `Proposal`, and `Approval` envelopes over authenticated Comlink peer channels before delegating cross-host work.
   - Enforce `data_regions` and `predecessor_digest` freshness checks at Comlink admission gates to reject stale cross-host amendments or out-of-region task dispatch.
3. **Nectere (Swarm Runtime & Two-Plane Board)**:
   - Surface `pactum` proposals and finalized `Agreement` digests as Commitment Cards on the Nectere Two-Plane Board and allow Nectere Accords to ratify policy amendments.
   - Feed `go run ./cmd/pactum demo` (and future live verification reports) into **Legatus** via the `agent-report/v1` envelope for operator visibility.

## Ecosystem

Run `go run ./cmd/pactum demo` to print an example report for [Legatus](https://github.com/WillBeebe/legatus).

The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).

The [Cogitamus research project](https://cogitamus.fyi/) tests whether a frozen listener can use four examples from two teachers to solve new problems. [Cogito](https://cogitamus.fyi/#cogito) is the individual model that chooses one question before selecting a patch.

## Website

The static site for [pactum.fyi](https://pactum.fyi) lives in [site/](site/) and has no dependencies. Check it with `go run ./cmd/pactum-site --check`, or run `go run ./cmd/pactum-site` and serve `site/dist`. To deploy, set the Vercel root directory to `site`.
