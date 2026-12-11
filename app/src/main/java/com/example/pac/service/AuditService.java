package com.example.pac.service;

import com.example.pac.audit.AuditChain;
import com.example.pac.domain.AuditLog;
import com.example.pac.dto.Dtos.AuditLogResponse;
import com.example.pac.dto.Dtos.PageResponse;
import com.example.pac.repository.AuditLogRepository;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    public static final String KIND_POLICY = "POLICY";
    public static final String KIND_REBAC = "REBAC";

    /** Serialises chain appends across all application instances (released at commit). */
    static final long CHAIN_LOCK_KEY = 7002L;

    private final AuditLogRepository repository;
    private final AuditChain chain;
    private final AdvisoryLock lock;

    public AuditService(AuditLogRepository repository, AuditChain chain, AdvisoryLock lock) {
        this.repository = repository;
        this.chain = chain;
        this.lock = lock;
    }

    /**
     * Appends one entry to the hash chain. Each append reads the current head and links to it, so
     * concurrent writers must be serialised: a transaction-scoped advisory lock does that without
     * locking the table for readers. Trade-off: audit writes are sequential (see ADR-007).
     */
    @Transactional
    public AuditLog record(UUID decisionId, String kind, Map<String, Object> subject, Map<String, Object> resource,
                           String action, boolean allowed, String reason) {
        lock.acquire(CHAIN_LOCK_KEY);
        AuditLog head = repository.findTopByHashIsNotNullOrderBySeqDesc().orElse(null);
        long seq = head == null ? 1 : head.getSeq() + 1;
        String prev = head == null ? AuditChain.GENESIS : head.getHash();
        // PostgreSQL stores microseconds; truncate up front so the hashed value is the stored value.
        Instant timestamp = Instant.now().truncatedTo(ChronoUnit.MICROS);

        String canonical = chain.canonical(seq, decisionId, timestamp, kind, subject, resource, action, allowed, reason);
        String hash = chain.hash(prev, canonical);
        return repository.save(new AuditLog(decisionId, kind, subject, resource, action, allowed, reason,
                timestamp, seq, prev, hash));
    }

    /**
     * Convenience for Rego/OPA decisions. Must itself be @Transactional: it calls the method above on
     * {@code this}, which bypasses the Spring proxy, so the transaction has to start here.
     */
    @Transactional
    public AuditLog record(UUID decisionId, Map<String, Object> subject, Map<String, Object> resource,
                           String action, boolean allowed, String reason) {
        return record(decisionId, KIND_POLICY, subject, resource, action, allowed, reason);
    }

    @Transactional(readOnly = true)
    public PageResponse<AuditLogResponse> list(int limit, int offset) {
        Page<AuditLog> page = repository.findAll(new OffsetLimit(offset, limit,
                Sort.by(Sort.Order.desc("timestamp"), Sort.Order.desc("seq"))));
        return new PageResponse<>(page.map(AuditLogResponse::from).getContent(), page.getTotalElements(), limit, offset);
    }

    /**
     * Spring Data pages by page number; the API exposes limit/offset, so this Pageable carries an
     * arbitrary row offset (not necessarily a multiple of the limit).
     */
    static final class OffsetLimit implements Pageable {
        private final long offset;
        private final int limit;
        private final Sort sort;

        OffsetLimit(long offset, int limit, Sort sort) {
            this.offset = offset;
            this.limit = limit;
            this.sort = sort;
        }

        @Override public int getPageNumber() { return (int) (offset / limit); }
        @Override public int getPageSize() { return limit; }
        @Override public long getOffset() { return offset; }
        @Override public Sort getSort() { return sort; }
        @Override public Pageable next() { return new OffsetLimit(offset + limit, limit, sort); }
        @Override public Pageable previousOrFirst() { return new OffsetLimit(Math.max(0, offset - limit), limit, sort); }
        @Override public Pageable first() { return new OffsetLimit(0, limit, sort); }
        @Override public Pageable withPage(int pageNumber) { return new OffsetLimit((long) pageNumber * limit, limit, sort); }
        @Override public boolean hasPrevious() { return offset > 0; }
    }
}
