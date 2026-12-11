package com.example.pac.rebac;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RelationTupleRepository extends JpaRepository<RelationTuple, UUID> {

    List<RelationTuple> findByObjectTypeAndObjectIdAndRelation(String objectType, String objectId, String relation);

    Optional<RelationTuple> findByObjectTypeAndObjectIdAndRelationAndSubjectTypeAndSubjectIdAndSubjectRelation(
            String objectType, String objectId, String relation, String subjectType, String subjectId, String subjectRelation);

    @Query("select distinct t.objectId from RelationTuple t where t.objectType = :type order by t.objectId")
    List<String> findObjectIds(@Param("type") String type, Pageable pageable);

    List<RelationTuple> findByObjectTypeOrderByObjectIdAscRelationAsc(String objectType, Pageable pageable);
}
