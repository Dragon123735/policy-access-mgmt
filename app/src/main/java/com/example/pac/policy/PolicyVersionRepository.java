package com.example.pac.policy;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PolicyVersionRepository extends JpaRepository<PolicyVersion, UUID> {

    List<PolicyVersion> findByPolicyIdOrderByVersionDesc(UUID policyId);

    Optional<PolicyVersion> findByPolicyIdAndVersion(UUID policyId, int version);
}
