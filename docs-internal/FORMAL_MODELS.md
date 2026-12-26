# Formal Models for Authorization and Protocol Safety

**Status:** Proposal
**Date:** 2026-11-28
**Related:** [AUDIT_2026_11.md](AUDIT_2026_11.md), [AUTHORIZATION.md](AUTHORIZATION.md), [SIGNATURES.md](SIGNATURES.md), [CLIENT_VERIFICATION_PLAN.md](CLIENT_VERIFICATION_PLAN.md)

## Motivation

The November 2026 audit found several bugs that each broke a property we believed held, but had never written down:

- **H1** (rights prefix without a trailing `/`) and **H6** (tools getting around the "can't grant more than you have" rule) let a user end up with rights that nobody gave them.
- **L1** (`{self}` / `{other}` resolving relative to the recipient) lets a grantor hand out rights it can't exercise itself.
- **C1** (the login challenge as a signing oracle) let a malicious server obtain a signature the user never meant to make.
- **H4** and **M1** (the local cache) let a server get a forked history past the clients' fork detection.
- The H1 work found a parity gap: TS treated a string role-grant `expires_at` as never expiring, while Python and the backend skipped the grant.

None of these were caught by tests, because the tests checked the rules one step at a time, against the cases their authors thought of. This doc proposes stating the key properties precisely and checking them mechanically: with small formal models, and with randomized tests that run the same traces through all three implementations.

## 1. The authorization property: no amplification

### Definitions

- **Principals:** the space owner (the space key `S…`), users (`U…`) and tools (`T…`).
- **Admin principals:** the owner, plus any user holding the `admin` role. They are trusted to grant anything.
- **Concrete rights:** a capability `c` held by principal `h` *denotes* a set of concrete `(op, path)` pairs, written `⟦c⟧_h`. Wildcards resolve against `h`: `{self}` is `h`, `{other}` is anyone except `h`, `{any}` is any single segment, and `{...}` is any suffix. `op: write` denotes create, modify and delete.
- **Effective rights** of a principal `p` at state `t`:
  - for a user `u`, the capabilities granted directly, plus those of every role granted to `u` that hasn't expired at `t`; `R(u, t)` is the union of `⟦c⟧_u` over those capabilities;
  - for a tool `T`, the capabilities granted directly; `R(T, t)` is the union of `⟦c⟧_T` over them. What `T` can actually do is `E(T, t)`, defined in the tool model below.

  Rights are always compared as concrete pairs, never as patterns. That is what makes L1 visible: `profiles/{self}` held by Alice and `profiles/{self}` granted to Bob are different sets.
- **Writes** are the state messages appended to the chain. Each has a sender and a time.

### The tool model

Two definitions, applied by the backend and both clients alike:

- **Valid registration.** A tool `T`'s registration (the current `auth/tools/{T}`) is valid only if its sender is an active user: a `U…` ID that is currently registered, enabled (`"enabled": true`, AUDIT_2026_11 M9) and trusted (the owner signs as its `U…` ID). `creator(T)` is that sender. A write that would set a registration from any other sender is rejected; one that is present anyway (inserted into storage) is treated as invalid. If the registration is invalid, `T` has no rights.
- **Effective rights.** For every capability-based permission check `T` makes (state writes, non-state topics, data, blobs, the non-state stream), `E(T, t) = R(T, t) ∩ R(creator(T), t)`, intersected on concrete pairs: `T`'s own capabilities resolved against `T` (`{self}` is `T`), and the creator's resolved against the creator (on whose behalf `T` acts). `E(T, t) = ∅` without a valid registration. Reading state is the separate active-membership exception for users and tools alike (L2), not part of `E(T)`.

Because the creator is always a user, the model is flat: no chains of tools, so no recursion and no cycles. No other rule is needed for tools (for example, no ban on tools writing tool rights), since every property below follows from `E(T) ⊆ R(creator(T))`.

### P1: per-step attenuation (local)

Every write by a non-admin principal `p` at time `t` that increases anyone's rights must stay within the **grant bound** `B(p, t)`:

- **Direct capability grant** of `c` to holder `h` (a write to `auth/users/{h}/rights/…` or `auth/tools/{h}/rights/…`): requires `⟦c⟧_h ⊆ B(p, t)`.
- **Role grant** of role `r` to `h`: requires `⟦c⟧_h ⊆ B(p, t)` for every capability `c` of `r` at time `t`.
- **Role-definition change** (adding capability `c` to role `r`): requires `⟦c⟧_h ⊆ B(p, t)` for every current holder `h` of `r`, and for any possible future holder. In practice that means checking against the wildcard holder.

The grant bound is:

- for a user, `B(u, t) = R(u, t)`, direct and role rights alike (until AUDIT_2026_11 L15 was fixed, capability grants counted only direct rights, which was stricter than this bound);
- for a tool, `B(T, t) = R(creator(T), t)`: the grant must pass the user check run against its creator, at the time of the grant. Separately, `T` needs permission on the grant's path from `E(T, t)`, like any write. `T` need not hold what it grants (an invitation tool grants the `user` role without having it).

  This is the rule H6 was missing: tools used to skip the check entirely. (An interim fix applied the same creator bound to grants only, recursing up chains of tools that created tools; a roles-only design checked once at delegation was also tried. Both were replaced by `E(T)`, see decision 2.)

P1 is what the code checks, one write at a time. On its own it doesn't prove that the system is safe, because the bugs above lived in how capabilities are *loaded* (H1) and in which principals the check *applies to* (H6), not in the check itself.

### P2: no amplification (global)

Take any state `t0`, any set `C` of non-admin principals, and any sequence of writes after `t0` in which every write is sent by a member of `C`, or by a principal registered or granted rights during that sequence. Let `N` be the principals that were registered, or gained rights, during the sequence. Then, at every later state `t`:

```
  ⋃_{p ∈ C ∪ N} R(p, t)  ⊆  ⋃_{c ∈ C} R(c, t0)
```

In words: a coalition acting without the admin can only redistribute rights its members already held. It can never create new ones, whether by making new users or tools, by granting roles, or by writing to rights-like paths.

- With `C` = every non-admin principal, P2 says that the total rights held outside the admin can only grow through an admin action.
- With `C` = one user, P2 says that one user can't escalate alone. H1 and H6 each break P2 with `C = {u}`.
- L1 breaks P2 with `C = {moderator, sock puppet}`. The moderator's `{other}` excludes the moderator. Once that is granted to the sock puppet, it resolves to include the moderator, so the coalition gains rights over the moderator's own paths that neither member held.

P1 at every step, together with correct loading of capabilities, should imply P2 by induction over the trace. In P2, read `R(T, t)` for a tool as `E(T, t)`, its effective rights. The argument we expect the models to confirm:

- **No tool exceeds its creator.** `E(T, t) ⊆ R(creator(T), t)` by construction, at every `t`, and the creator is a user. So whatever a tool holds or does, its creator holds or could do at the same moment, and tools contribute nothing to the union in P2 beyond what users hold. A tool with an invalid registration contributes nothing at all.
- **Coalitions are closed under `creator`.** A tool acts with its creator's authority: its grants are bounded by the creator, not by `E(T)`, so an invitation tool hands out a role it doesn't hold. A coalition that holds a tool's key therefore holds that much of the creator's authority, so P2 is stated for coalitions `C` that contain the creator of every tool in them. (A tool made by the admin is an admin action, outside P2, like any other.)
- **Let** `U = ⋃_{c ∈ C} R(c, t0)`, over the users in `C`. **Invariant:** every user `p ∈ C ∪ N` has `R(p, t) ⊆ U` at every state `t` in the sequence.
- **Base.** At `t0`, by definition.
- **Step.** Take a write by `p` at `t`.
  - A capability grant or role-definition change by a user: the superset check gives `⟦c⟧ ⊆ R(p, t) ⊆ U`.
  - A role grant of `r` by a user: the superset check puts `r`'s capabilities within `R(p, t) ⊆ U`.
  - Any grant by a tool `T`: P1 runs the user check against `creator(T)`, so what is granted is within `R(creator(T), t) ⊆ U`.
  - A change to a tool's own rights `R(T)`, by anyone: it can't raise `E(T)` above `R(creator(T), t) ⊆ U`.
  - Member creation adds a principal with no rights, *if* nothing is left under its `rights/` and `roles/` from an earlier registration (see decision 5); a tool registration is valid only from a user, so a new tool's `E` is bounded by that user. Deletions, revocations and disabling only shrink rights, and shrink the creator's tools' rights with them.

  So every principal's rights stay within `U` at `t + 1`. P2 for tools then follows from P2 for users and `E(T) ⊆ R(creator(T))`.

The models must include the wildcard holder in role-definition changes, and resolve `{self}` and `{other}` per principal when intersecting (the L1 issue), so that the tool's and the creator's halves of `E(T)` are compared as concrete pairs.

### Decisions the property forces

Writing P2 down makes several current behaviours explicit. Each needs a deliberate decision, recorded in AUTHORIZATION.md:

1. **No cascade on revocation.** Rights granted by a principal who is later removed, or who later loses the right, stay in place. P2 still holds, because the grantor held those rights at `t0`. But it means that revoking a grantor doesn't undo what they granted. Keep this or change it, but state it either way.
2. **Revocation cascades for tools, not for users.** A tool's rights are recomputed from its creator's current rights at every check (`E(T)`), so a tool loses a right the moment its creator does, and everything when its creator is removed. Users' grants don't cascade (decision 1): users are principals in their own right, while a tool is a delegation of its creator's authority and can never be worth more than its creator. Two alternatives were dropped: bounding only a tool's grants by its creator (the interim H6 fix), which left the tool's other actions unbounded and needed a recomputed chain of creators with cycle checks; and a roles-only design checked once at delegation, which was static and didn't cascade.
3. **Role expiry.** It is judged at the time of the write. P2 uses `R(p, t)` with expiry applied, so a write made after expiry gives nothing.
4. **Meta-rights.** A right to write under `state/auth/…` is itself a right to change rights. P2 treats it like any other concrete pair, so holding `create state/auth/users/{any}/rights/{...}` lets you grant only what you hold, not everything. The model must include `auth/` paths in the path universe, or this case disappears.
5. **Dormant rights (M9).** A disabled member keeps their rights and role grants in the state; they are inert (`R(p, t) = ∅` while disabled) and come back if the member is re-enabled. Re-enabling is a `modify` of `auth/users/{id}` (or `auth/tools/{id}`), and re-creating a *deleted* registration is a `create` (the accepted risk). Either revives rights that need not be within `U`, so `modify` (and, after a delete, `create`) on registrations is a meta-right that P2 must model: the enabled bit and deleted-vs-disabled belong in the state, and the step case must treat a re-enable or re-create as granting the dormant rights. Today the system relies on who holds these rights (invitations hold only `create`, and the SDK disables rather than deletes), and `purge` removes dormant rights for good.

## 2. Background

- **HRU** (Harrison, Ruzzo and Ullman, 1976) showed that "can right `r` ever leak to principal `p`?" is undecidable for general access-matrix systems. Any analysis needs a restricted model.
- **Take-Grant** (Jones, Lipton and Snyder) and Sandhu's **SPM** and **TAM** are restricted models in which that question is decidable. The restriction that matters here is attenuation: rights may only be passed on in a form no larger than the sender holds. rEEEductio already has it, as long as P1 applies to every principal. That is why bounded model checking is likely to be informative.
- **RT** (Li, Mitchell and Winsborough) is a role-based trust-management language whose safety and availability questions reduce to Datalog. Its structure (roles, delegation, attenuation) is the closest published match to ours.
- **Biscuit** and **UCAN** are capability-token systems that build attenuation into the token itself. Every delegation carries its parent chain and can only narrow it. They are worth reading for how tools could carry their creator's bound explicitly.
- **Cedar** (AWS) has its authorization semantics formalized and proved in Lean. The production implementation is then tested against the proved model with random inputs. That pairing of a formal model with testing of the real code against it is the template this proposal follows, at a smaller scale.

## 3. Proposed work

The phases are ordered by value for effort. Each one stands on its own.

### Phase 1: differential property-based tests (highest return)

Build a shared **trace format** (JSON): a list of principals and their keys, followed by writes `(sender, path, value | delete, time)`. Then:

- **Generator:** Hypothesis (Python) produces random traces: grants, role definitions, role grants, tool creation, tool grants, deletes, expiries, and writes to near-miss paths such as `rights`, `rightsX`, `rights/a/b`, `{self}` and `{other}`. Saved traces are replayed by fast-check (TS) and by the backend tests.
- **Oracle 1, cross-implementation agreement:** the backend's `check_permission`, Python's `StateReplay` and TS's `StateReplay` must agree on every write (accepted or rejected) and on every permission query afterwards. That would have caught the `expires_at` parity gap.
- **Oracle 2, P2:** after each trace, compute `R(p, t)` for every principal over a finite universe of concrete paths. Check P2 with `C` = all non-admin senders, and again with each single sender.
- **Location:** `backend/tests/test_authz_properties.py`, `python-sdk/tests/test_authz_properties.py` and `typescript-sdk/src/__tests__/authzProperties.test.ts`, with shared traces under a common fixtures directory. Failing traces are shrunk and saved as regression fixtures.

Estimated cost: a few days. It runs in CI.

### Phase 2: Alloy model of the authorization rules

An Alloy model of the rules as they stand after the H6 fix:

- **Signatures:** principals by kind, a small tree of path segments including `auth/…`, capability patterns with the four wildcard kinds, roles, and the subsumption relation `covers`.
- **Operations:** register, grant a capability, define a role, grant a role, create a tool, delete, and expire.
- **Checks:** assert P1 ⇒ P2 within small scopes (3–4 principals, 2–3 roles, paths 3–4 segments deep). Each known bug should appear as a counterexample when its fix is removed from the model:
  - H1, by modelling loading by prefix;
  - H6, by omitting the tool bound;
  - L1, by resolving the wildcards relative to the recipient.
- **Location:** `formal/alloy/authz.als`, with a README listing the checks and the scopes used.

The model is only useful if it matches the code. Phase 1's traces can be exported from Alloy instances, which keeps the two connected.

Estimated cost: about a week, including learning time.

### Phase 3: Tamarin (or ProVerif) model of the signature protocol

- **Model:** one identity key used for login, message, data-entry and registration signatures, with the labels from SIGNATURES.md, and the server as a Dolev–Yao attacker.
- **Lemmas:**
  - if a client accepts a state message as signed by user `u`, then `u` signed exactly that message;
  - likewise for data entries;
  - a login signature for space `A` can't be used to log in to space `B`.
- **Check:** with the labels removed, the tool should rediscover C1. With them in place, the lemmas should hold.
- **Also covers** the admin-login caveat in SIGNATURES.md (the space ID comes from the server), to see what it allows.
- **Location:** `formal/tamarin/signatures.spthy`.

Estimated cost: about a week.

### Phase 4: TLA+ models of the concurrent parts

TLA+ with TLC (or Apalache) suits races and interleavings, which Alloy and unit tests rarely catch:

- **Backend:**
  - the chain compare-and-swap with several writers and instances;
  - cache invalidation across instances (H8);
  - the atomic tool use counter (H9).
- **Clients:** fork detection and the cache anchor from the H4/M1 fix, against a server that can reorder, drop, replay or fork messages and rewrite timestamps.

  The invariant is that a client never accepts two incompatible histories of the same topic without raising `ChainError`.

Estimated cost: one to two weeks.

## 4. What each phase would have caught

| Finding | Phase 1 | Phase 2 | Phase 3 | Phase 4 |
|---|:-:|:-:|:-:|:-:|
| C1 signing oracle | | | ✓ | |
| H1 rights prefix | ✓ | ✓ | | |
| H2 type confusion | ✓ (with malformed values) | | | |
| H4 / M1 cache forks | | | | ✓ |
| H6 tools getting around the grant rule | ✓ | ✓ | | |
| H8 per-instance caches | | | | ✓ |
| H9 use counter races | | | | ✓ |
| L1 `{self}` / `{other}` | ✓ | ✓ | | |
| `expires_at` parity gap | ✓ | | | |

## 5. Open questions

- Is "admin" exactly the owner plus holders of the `admin` role, or can other roles be declared trusted? P2 needs a precise set.
- Should revocation cascade (decision 1)? That changes P2's statement, the model, and the backend's data structures.
- Where should the `formal/` directory live, and should Alloy, Tamarin and TLC run in CI? They are slow and need their own toolchains. A reasonable compromise: Phase 1 runs on every commit, and the formal models run on demand and before releases.
- How far should Phase 1's path universe go? Too small and wildcard bugs are missed; too large and every check gets slow. Start with the near-miss paths listed above.
