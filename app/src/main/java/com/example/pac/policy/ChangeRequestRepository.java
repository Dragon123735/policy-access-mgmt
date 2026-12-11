package com.example.pac.policy;

import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ChangeRequestRepository extends JpaRepository<ChangeRequest, UUID> {

    List<ChangeRequest> findTop200ByOrderByRequestedAtDesc();

    List<ChangeRequest> findTop200ByStatusOrderByRequestedAtDesc(ChangeStatus status);

    /** Row lock: two admins approving the same request at once must not both apply it. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from ChangeRequest c where c.id = :id")
    Optional<ChangeRequest> findForUpdate(@Param("id") UUID id);
}
