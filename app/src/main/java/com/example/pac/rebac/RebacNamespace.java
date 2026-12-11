package com.example.pac.rebac;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Map;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "rebac_namespaces")
public class RebacNamespace {

    @Id
    private String name;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(nullable = false, columnDefinition = "jsonb")
    private Map<String, Object> config;

    @Column(name = "updated_by", nullable = false) private String updatedBy;
    @Column(name = "updated_at", nullable = false) private Instant updatedAt;

    protected RebacNamespace() {}

    public RebacNamespace(String name, Map<String, Object> config, String updatedBy) {
        this.name = name;
        update(config, updatedBy);
    }

    public void update(Map<String, Object> config, String updatedBy) {
        this.config = config;
        this.updatedBy = updatedBy;
        this.updatedAt = Instant.now();
    }

    public String getName() { return name; }
    public Map<String, Object> getConfig() { return config; }
    public String getUpdatedBy() { return updatedBy; }
    public Instant getUpdatedAt() { return updatedAt; }
}
