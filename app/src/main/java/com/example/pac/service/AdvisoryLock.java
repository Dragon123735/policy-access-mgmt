package com.example.pac.service;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Transaction-scoped PostgreSQL advisory locks. The lock is taken through the SAME EntityManager (hence
 * the same connection and transaction) as the surrounding JPA work, so it is held until that transaction
 * commits or rolls back. (Taking it through a separate JdbcTemplate connection would release it at once
 * and serialise nothing; AuditChainIntegrationTest.concurrentWritersStillProduceOneUnbrokenChain guards this.)
 */
@Component
public class AdvisoryLock {

    @PersistenceContext
    private EntityManager em;

    /** Blocks until the lock is free. Must be called inside a transaction. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void acquire(long key) {
        em.createNativeQuery("select cast(pg_advisory_xact_lock(:key) as text)")
                .setParameter("key", key)
                .getSingleResult();
    }
}
