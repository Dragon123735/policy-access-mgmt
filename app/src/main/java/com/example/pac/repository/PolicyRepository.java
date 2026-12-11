package com.example.pac.repository;

import com.example.pac.domain.Policy;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface PolicyRepository extends JpaRepository<Policy, UUID> {

    boolean existsByName(String name);

    /** Row lock so concurrent approvals of changes to the same policy are applied one at a time. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select p from Policy p where p.id = :id")
    Optional<Policy> findForUpdate(@Param("id") UUID id);

    boolean existsByNameAndIdNot(String name, UUID id);
}
