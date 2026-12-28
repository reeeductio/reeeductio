# M4 review

**Date:** 2026-12-27
**Scope:** the uncommitted M4 changes on branch `security-audit-2026-11` (M4a client replay, M4b invitation defaults, M4c backend expiry), as described in [AUDIT_2026_11.md](AUDIT_2026_11.md#m4-invitations-have-no-use-limit-or-expiry-clients-dont-enforce-use_limit).
**Method:** code reading. The test suites weren't re-run for this review.

**Verdict:** M4 shouldn't be marked fixed until the use-count divergence below is fixed. The rest is sound; the remaining items are minor.

## Must fix: the backend and client replay count tool uses differently

**Where:**
- Backend: `Space._reserve_tool_use` and `Space._initialize_tool_usage` in `backend/space.py`, and `try_consume_tool_use` / `initialize_tool_usage` in `backend/sql_message_store.py` (and the Firestore equivalents).
- Client: `StateReplay` in `python-sdk/reeeductio/replay.py` and `typescript-sdk/src/replay.ts` (`_tool_state_write_positions` / `toolStateWritePositions`), with `tool_state_write_rejection` / `toolStateWriteRejection` in the two `authz` modules.

**Problem:** the backend counts a tool's writes only while the tool has a `use_limit`:
- with no limit, `_reserve_tool_use` returns before counting anything;
- the counter row is created at tool creation only if a limit is set; otherwise it is created at 0 on the first limited write.

Client replay instead counts every accepted STATE write the tool has ever made, including writes made while it had no limit. So the documented invariant, that the client's count is a lower bound on the server's, doesn't hold once a tool's limit is added, or removed and added back, after the tool has written.

**Failure scenario (honest server, no attacker):**

1. A tool is created with no `use_limit`. That's the default for `create_tool` / `createTool`, and for every invitation created before M4b.
2. The tool makes 3 STATE writes.
3. Its creator modifies `auth/tools/T` to add `use_limit: 2`. This is the obvious way to cap an old unlimited invitation, and the new docs say existing invitations are not migrated.
4. The backend creates the counter at 0 and accepts the tool's next STATE write.
5. Client replay counts 3 prior writes against a limit of 2 and rejects that message with `UnauthorizedWriteError`.

From then on, `sync_state()` / `syncState()` fails permanently for every client of the space: the replay fails closed on a message the server legitimately accepted. Removing the limit, writing, and then setting a limit again leads to the same result.

**Test gap:** every new M4 test creates the tool with its limit already set. No test changes the limit after creation.

**Recommended fix:** in both SDKs, count a tool's STATE write only when the tool's registration had a non-null `use_limit` in the view just before that write. This matches the backend's semantics exactly and needs no backend change.

The alternative is for the backend to count every tool write, limited or not: create the counter at every tool creation and always reserve. That makes `use_count` mean "all writes since creation", but it adds a store write to every write by an unlimited tool.

**Tests to add:** a shared scenario run by all three codebases, in the style of `shared-test-fixtures/h6_tool_scenarios.json`. It should cover:
- unlimited → N writes → limit added → writes accepted up to the limit, then rejected;
- limited → limit removed → writes → limit re-added;
- the backend and both replays agreeing on every decision.

## Verified sound

- **Expiry timestamps agree.** `post_message` computes the final `server_timestamp`, including the bump past the previous message, before it calls `_tool_write_gate`. The backend therefore checks expiry at the same timestamp the client replays against, and an honest server can't accept a STATE write that the client's expiry check then rejects.
- **Expiry is enforced on every backend access path.** Every `authenticate_request` and `verify_jwt` call site in `backend/space.py` and `backend/main.py` reaches `_current_tool_definition`, either directly or through `_tool_write_gate`, `_check_state_read`, `_check_topic_read` or `_authorize_blob`. That covers login, refresh, state and topic reads, `get_data`, blob upload, download, delete and presign, OPAQUE, admin endpoints, and WebSocket connect, frame, keep-alive and broadcast.
- **Validation is consistent across the three codebases.** The expiry boundary is strictly `now > expires_at`. Malformed `expires_at` and `use_limit` values fail closed. The safe-integer domain is the same in all three.
- **The invitation budget is right.** `use_limit = 2 * max_users` correctly replaces the audit's original `use_limit = 1` suggestion, because redeeming an invitation takes two writes (the user entry and the role grant). The remaining risks are documented accurately in the audit and in `docs/how-to/add-users.md`: the budget can be spent on role-less users, a deleted `roles/user` entry can be re-created, and the invitation key is a bearer credential.

## Minor

1. **Expiry checks are scattered.** `_current_tool_definition` is added at about 15 separate call sites. Keeping `authenticate_request` stateless for M2's ordering is a valid reason, but a future endpoint could easily miss the check. Consider one `authenticate_current(token)` helper that every read path uses, leaving only the M2 write path stateless.
2. **Private method called from the routes.** `backend/main.py` calls `space._current_tool_definition(...)` in four places. Make it a public method, for example `check_current_access`.
3. **Store reads on every WebSocket frame.** `handle_websocket` now re-checks membership and tool expiry after every incoming frame, so a client sending many pings causes many store reads, which Firestore bills per read. It's no worse than spamming REST requests, but checking at most once every few seconds per socket would bound the cost.
4. **Two ways of identifying a tool.** Replay records positions using `sender.startswith("T")` / `startsWith('T')`, while the rejection check uses `_is_tool` / `isTool`. Use the same helper in both places.
5. **Stale audit status line.** The Status section of `AUDIT_2026_11.md` lists L3 under both "Partly addressed" and "Open" (in "L3–L5"). Pick one.

## Resolution (2026-12-27)

- **Use-count divergence fixed.** `tool_state_write_policy` / `toolStateWritePolicy` now returns both the rejection and whether an accepted write consumes budget. Replay records a STATE write only when the registration immediately before it has a non-null `use_limit`, matching the backend through limit additions, removals, and re-additions. This also removes the separate `startswith("T")` recording path.
- **Shared regressions added.** `shared-test-fixtures/m4_tool_usage_scenarios.json` runs against the real backend and actual signed Python/TypeScript `StateReplay` candidates. It covers unlimited→limited and limited→unlimited→limited, asserting identical decisions and operational/replay counts after every step, including rejected writes.
- **Real-backend e2e added.** `python-sdk/tests/test_state_replay_e2e.py::test_replay_agrees_with_backend_when_tool_limit_changes` uses real SDK tool-definition and state-write APIs, server timestamps and lazy counter creation, explicit 403 limit refusals, and a fresh client comparing every replayed hash with the backend's chain. The post route now maps the specific "exceeded use limit" denial to 403 rather than 401.
- **Minor items addressed.** Ordinary read paths now have `authenticate_current`; routes use public `check_current_access` or that helper; frame-triggered WebSocket current-access reads are limited to one per five seconds per socket while keep-alives and broadcasts still force checks; and L3 appears only under Open, with its fixed race noted there.
- **Final verification:** backend **680 passed / 8 skipped**; Python **1317 passed / 101 e2e deselected**; TypeScript **889 passed**, type-check and lint clean; focused live-backend invitation/replay and limit-transition e2e **13 passed**; MkDocs build and `git diff --check` passed. Temporary live-test processes and data were removed.
