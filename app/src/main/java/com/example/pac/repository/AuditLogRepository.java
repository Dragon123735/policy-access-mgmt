package com.example.pac.repository;

import com.example.pac.domain.AuditLog;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditLog, UUID> {

    /** The current chain head (highest seq). Legacy rows without a hash are not part of the chain. */
    Optional<AuditLog> findTopByHashIsNotNullOrderBySeqDesc();

    /** Keyset pagination over the chain, oldest first. */
    List<AuditLog> findTop500BySeqGreaterThanAndHashIsNotNullOrderBySeqAsc(long seq);

    long countByHashIsNull();

    /** Most recent Rego/OPA decisions (used to replay them against a candidate policy). */
    List<AuditLog> findByKindOrderByTimestampDesc(String kind, Pageable pageable);
}
