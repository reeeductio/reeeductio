1. ~~Refactor tests into smaller pieces, use a framework like pytest~~ ✓
2. ~~Rename the ...Manager classes to ...Store to better reflect what they do~~ ✓
3. ~~Create a MessageStore base class and SqlMessageStore, move current message storage from database.py into it~~ ✓
4. Create LmdbStateStore using LMDB
5. ~~Create a more generic SqlStateStore that can be a parent of SqliteStateStore, for future postgres or mysql support~~ ✓
6. ~~Create a more generic SqlMessageStore that can be a parent of SqliteMessageStore, for future postgres or mysql support~~ ✓
7. ~~Add support for websocket on /channel/{channel_id}/stream~~ ✓
8. ~~Add support for loading config from a file and/or environment variables~~ ✓
9. ~~Investigate adding caching for state and messages - look at functools, or write our own with a dictionary for easier manual update/invalidation~~ ✓
10. ~~Add or integrate OPRF service - look at https://github.com/nthparty/oprf and https://github.com/nthparty/oprfs~~ x
11. ~~Prep for running on Google serverless~~ ✓
12. ~~Create Dockerfile~~ ✓
13. ~~Think about moving each channel to use its own embedded databases~~  ✓
14. ~~Require SHA256 checksum on signed url uploads~~ ✓
15. ~~Add size limits for messages and blobs~~ ✓
16. ~~Fix vulnerability in authz where we're not verifying the full signature chain back to the creator public key (URGENT)~~ ✓
17. ~~Verify state signatures in the state store get_state() before adding to the cache, then we don't have to validate again and again in the Channel~~ ✓
18. ~~Add an authz cache of public keys that we've already validated chain of trust all the way back to the creator key~~ ✓
19. ~~Add logging~~ ✓
20. ~~Require capability for getting or putting blobs, based on state path `blobs/{blob_id}`~~ ✓
21. ~~Revisit ADMIN.md design in light of new limited `must_be_owner` capabilities~~ ✓
22. ~~Ensure that the Space rejects state entries that are too old ie from before `time.time() * 1000 - epsilon` where `epsilon` is typical internet clock skew.  This prevents replay attacks and is the whole purpose of including a `signed_at` field in the state entry in the first place.  (URGENT)~~ ✓
23. ~~Bugfix: Add message type to the message hash computation~~ ✓
24. ~~Bugfix: Check signatures for kv data entries~~ ✓
25. ~~Don't automatically create spaces on first use, unless a specific config flag is set (for testing)~~ ✓
26. Fix the failing blob e2e test, `tests/e2e/test_e2e_basic.py::TestBlobs::test_upload_and_download_blob`
    - The upload goes through the 307 redirect to MinIO, then the download from the backend returns 404 `{"detail":"Blob not found"}`
    - It already failed before the November 2026 audit work (checked against `ecae466`), so it isn't caused by the signature changes
    - It may be related to audit finding M8 (S3 upload URLs, `main.py:855-876`, `s3_blob_store.py:200-255`), or it may be the test's MinIO URL rewriting or the e2e config
