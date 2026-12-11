package com.example.pac.service;

import com.example.pac.domain.AuditLog;
import com.example.pac.dto.Dtos.AuditLogResponse;
import com.example.pac.dto.Dtos.PageResponse;
import com.example.pac.repository.AuditLogRepository;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    private final AuditLogRepository repository;

    public AuditService(AuditLogRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public void record(UUID decisionId, Map<String, Object> subject, Map<String, Object> resource,
                       String action, boolean allowed, String reason) {
        repository.save(new AuditLog(decisionId, subject, resource, action, allowed, reason, Instant.now()));
    }

    @Transactional(readOnly = true)
    public PageResponse<AuditLogResponse> list(int limit, int offset) {
        Page<AuditLog> page = repository.findAll(new OffsetLimit(offset, limit, Sort.by(Sort.Direction.DESC, "timestamp")));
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
