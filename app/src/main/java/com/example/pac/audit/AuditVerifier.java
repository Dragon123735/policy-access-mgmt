package com.example.pac.audit;

import com.example.pac.domain.AuditLog;
import com.example.pac.repository.AuditLogRepository;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Walks the whole chain and recomputes every link. Detects: modified entries, deleted entries (gaps),
 * inserted/forged entries (no valid HMAC without the key), reordering, and - when the caller supplies a
 * previously recorded checkpoint - truncation of the tail and rewriting of history before that point.
 */
@Service
public class AuditVerifier {

    public record Head(long seq, String hash) {}

    public record Result(boolean valid, long entriesChecked, long legacyEntries, Long headSeq, String headHash,
                         Long failedSeq, String reason) {}

    private final AuditLogRepository repository;
    private final AuditChain chain;

    public AuditVerifier(AuditLogRepository repository, AuditChain chain) {
        this.repository = repository;
        this.chain = chain;
    }

    @Transactional(readOnly = true)
    public Head head() {
        return repository.findTopByHashIsNotNullOrderBySeqDesc()
                .map(a -> new Head(a.getSeq(), a.getHash()))
                .orElse(new Head(0, AuditChain.GENESIS));
    }

    /**
     * @param expectedSeq  optional checkpoint: a (seq, hash) pair recorded earlier, e.g. from {@link #head()}.
     *                     The log must still contain exactly that entry; a shorter log means truncation.
     * @param expectedHash hash that the entry at {@code expectedSeq} must have
     */
    @Transactional(readOnly = true)
    public Result verify(Long expectedSeq, String expectedHash) {
        long checked = 0;
        long lastSeq = 0;
        String lastHash = AuditChain.GENESIS;
        String hashAtCheckpoint = null;

        while (true) {
            List<AuditLog> batch = repository.findTop500BySeqGreaterThanAndHashIsNotNullOrderBySeqAsc(lastSeq);
            if (batch.isEmpty()) {
                break;
            }
            for (AuditLog entry : batch) {
                long seq = entry.getSeq();
                if (seq != lastSeq + 1) {
                    return fail(checked, lastSeq, lastHash, seq,
                            "entries missing between seq " + lastSeq + " and " + seq + " (deleted or reordered)");
                }
                if (!AuditChain.equal(entry.getPrevHash(), lastHash)) {
                    return fail(checked, lastSeq, lastHash, seq, "prev_hash does not match the preceding entry");
                }
                String canonical = chain.canonical(seq, entry.getDecisionId(), entry.getTimestamp(), entry.getKind(),
                        entry.getSubject(), entry.getResource(), entry.getAction(), entry.isAllowed(), entry.getReason());
                if (!AuditChain.equal(chain.hash(lastHash, canonical), entry.getHash())) {
                    return fail(checked, lastSeq, lastHash, seq, "hash mismatch: entry was modified or forged");
                }
                if (expectedSeq != null && seq == expectedSeq) {
                    hashAtCheckpoint = entry.getHash();
                }
                lastSeq = seq;
                lastHash = entry.getHash();
                checked++;
            }
        }

        if (expectedSeq != null) {
            if (lastSeq < expectedSeq) {
                return fail(checked, lastSeq, lastHash, null,
                        "log ends at seq " + lastSeq + " but a checkpoint at seq " + expectedSeq
                                + " was recorded: tail truncated");
            }
            if (expectedHash != null && !AuditChain.equal(hashAtCheckpoint, expectedHash)) {
                return fail(checked, lastSeq, lastHash, expectedSeq,
                        "entry at checkpoint seq " + expectedSeq + " differs from the recorded hash: history was rewritten");
            }
        }
        return new Result(true, checked, repository.countByHashIsNull(), lastSeq, lastHash, null, null);
    }

    private Result fail(long checked, long lastSeq, String lastHash, Long failedSeq, String reason) {
        return new Result(false, checked, repository.countByHashIsNull(), lastSeq, lastHash, failedSeq, reason);
    }
}
