# ADR-007: Tamper-evident audit log: keyed hash chain + append-only trigger

* Status: accepted
* Date: 2026-12

## Context
Audit rows in a normal table can be edited or deleted by anyone with write access, which is exactly what an attacker (or an embarrassed insider) does first.
We want modification to be *detectable* even by someone who controls the database.

## Decision
Each entry stores `seq` (gap-free, 1-based), `prev_hash` and `hash = HMAC-SHA256(key, prev_hash ‖ "\n" ‖ canonical(entry))`.

* **Canonical form**: sorted-key JSON, numbers normalised through `BigDecimal` (so `1`, `1.0`, `1e0` hash alike after a PostgreSQL `jsonb` round trip), timestamps truncated to microseconds (PostgreSQL's precision) *before* hashing.
* **Keyed**: a plain SHA-256 chain can be recomputed by anyone with SQL access. With an HMAC key kept outside the database (`AUDIT_HMAC_KEY`), a DB-only attacker cannot forge a valid entry.
* **Serialised appends**: a transaction-scoped advisory lock (key 7002) around "read head → compute → insert". It is taken through the JPA `EntityManager` so it shares the transaction; `AdvisoryLock` requires an existing transaction (`MANDATORY`). A test with six concurrent writers guards this: it caught a real bug where a proxy-bypassing self-call ran without a transaction and the lock was released instantly.
* **Defence in depth**: a `BEFORE UPDATE OR DELETE` trigger blocks casual edits (including SQL injection through the app user). A table owner can disable it; the chain is what detects that.
* **Verification**: `/audit/verify` recomputes the chain (gaps, `prev_hash`, hash). Tail truncation is invisible to any self-contained chain, so `/audit/head` returns a checkpoint `(seq, hash)` to store elsewhere; `verify?expected_seq&expected_hash` then detects truncation and rewrites. Rows from before the migration are counted as "legacy" and not covered.

## Alternatives considered
* **Plain hash chain** (no key): rejected, forgeable with DB access alone.
* **Merkle tree / transparency log, external anchoring**: stronger; needs infrastructure outside this repo (roadmap).
* **Database-native (pgaudit, WORM storage)**: complementary, not self-verifying.

## Consequences
* (+) Edits, mid-deletes, key-less forgeries and (with a checkpoint) truncation are detected: tested and demonstrated live.
* (−) **Whoever holds the HMAC key and the database can rewrite history** (R2). Keep the key away from DBAs; use a KMS; anchor heads externally (R4).
* (−) Appends are sequential: throughput is bounded by one lock and a failed audit write fails the decision (R10). Not benchmarked.
* (−) Rotating the HMAC key breaks verification of older entries unless a key-id is added (not implemented).
