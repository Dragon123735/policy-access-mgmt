package com.example.pac.rebac;

import com.example.pac.rebac.RebacEvaluator.ObjectRef;
import com.example.pac.rebac.RebacEvaluator.Tuple;
import com.example.pac.rebac.RebacEvaluator.TupleStore;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Optional;
import org.springframework.stereotype.Component;

/** TupleStore backed by PostgreSQL. */
@Component
public class JpaTupleStore implements TupleStore {

    private final RelationTupleRepository tuples;
    private final RebacNamespaceRepository namespaces;
    private final ObjectMapper mapper;

    public JpaTupleStore(RelationTupleRepository tuples, RebacNamespaceRepository namespaces, ObjectMapper mapper) {
        this.tuples = tuples;
        this.namespaces = namespaces;
        this.mapper = mapper;
    }

    @Override
    public List<Tuple> tuples(ObjectRef object, String relation) {
        return tuples.findByObjectTypeAndObjectIdAndRelation(object.type(), object.id(), relation).stream()
                .map(t -> new Tuple(t.getSubjectType(), t.getSubjectId(), t.getSubjectRelation()))
                .toList();
    }

    @Override
    public Optional<NamespaceConfig> namespace(String objectType) {
        return namespaces.findById(objectType).map(n -> NamespaceConfig.parse(mapper.valueToTree(n.getConfig())));
    }
}
