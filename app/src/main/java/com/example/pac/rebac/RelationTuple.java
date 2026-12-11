package com.example.pac.rebac;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** One relationship fact: {@code object#relation@subject}, e.g. {@code doc:readme#viewer@user:alice}. */
@Entity
@Table(name = "relation_tuples")
public class RelationTuple {

    @Id
    private UUID id;
    @Column(name = "object_type", nullable = false, updatable = false) private String objectType;
    @Column(name = "object_id", nullable = false, updatable = false) private String objectId;
    @Column(nullable = false, updatable = false) private String relation;
    @Column(name = "subject_type", nullable = false, updatable = false) private String subjectType;
    @Column(name = "subject_id", nullable = false, updatable = false) private String subjectId;
    @Column(name = "subject_relation", nullable = false, updatable = false) private String subjectRelation;
    @Column(name = "created_by", nullable = false, updatable = false) private String createdBy;
    @Column(name = "created_at", nullable = false, updatable = false) private Instant createdAt;

    protected RelationTuple() {}

    public RelationTuple(String objectType, String objectId, String relation, String subjectType,
                         String subjectId, String subjectRelation, String createdBy) {
        this.id = UUID.randomUUID();
        this.objectType = objectType;
        this.objectId = objectId;
        this.relation = relation;
        this.subjectType = subjectType;
        this.subjectId = subjectId;
        this.subjectRelation = subjectRelation;
        this.createdBy = createdBy;
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public String getObjectType() { return objectType; }
    public String getObjectId() { return objectId; }
    public String getRelation() { return relation; }
    public String getSubjectType() { return subjectType; }
    public String getSubjectId() { return subjectId; }
    public String getSubjectRelation() { return subjectRelation; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
}
