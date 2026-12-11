package com.example.pac.rebac;

import com.example.pac.exception.Exceptions.BadRequestException;
import com.example.pac.exception.Exceptions.ConflictException;
import com.example.pac.exception.Exceptions.ForbiddenException;
import com.example.pac.exception.Exceptions.NotFoundException;
import com.example.pac.rebac.RebacDtos.CheckRequest;
import com.example.pac.rebac.RebacDtos.CheckResponse;
import com.example.pac.rebac.RebacDtos.ListObjectsRequest;
import com.example.pac.rebac.RebacDtos.ListObjectsResponse;
import com.example.pac.rebac.RebacDtos.TupleRequest;
import com.example.pac.rebac.RebacEvaluator.CheckResult;
import com.example.pac.rebac.RebacEvaluator.ObjectRef;
import com.example.pac.rebac.RebacEvaluator.SubjectRef;
import com.example.pac.security.Caller;
import com.example.pac.service.AuditService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RebacService {

    private static final Pattern OBJECT = Pattern.compile("([a-z][a-z0-9_]{0,63}):([A-Za-z0-9_.@+/\\-]{1,255})");
    private static final Pattern SUBJECT = Pattern.compile(OBJECT.pattern() + "(?:#([a-z][a-z0-9_]{0,63}))?");
    private static final int MAX_CANDIDATES = 10_000;

    private final RelationTupleRepository tuples;
    private final RebacNamespaceRepository namespaces;
    private final JpaTupleStore store;
    private final AuditService audit;
    private final ObjectMapper mapper;

    public RebacService(RelationTupleRepository tuples, RebacNamespaceRepository namespaces,
                        JpaTupleStore store, AuditService audit, ObjectMapper mapper) {
        this.tuples = tuples;
        this.namespaces = namespaces;
        this.store = store;
        this.audit = audit;
        this.mapper = mapper;
    }

    // ---- schema -------------------------------------------------------------------------------------

    @Transactional
    public RebacNamespace putNamespace(String name, JsonNode config, Caller caller) {
        if (!NamespaceConfig.NAME.matcher(name).matches()) {
            throw new BadRequestException("namespace name must match " + NamespaceConfig.NAME.pattern());
        }
        NamespaceConfig.parse(config);                       // validates; throws 400 with a precise message
        @SuppressWarnings("unchecked")
        Map<String, Object> asMap = mapper.convertValue(config, Map.class);
        RebacNamespace ns = namespaces.findById(name).orElse(null);
        if (ns == null) {
            ns = new RebacNamespace(name, asMap, caller.username());
        } else {
            ns.update(asMap, caller.username());
        }
        return namespaces.save(ns);
    }

    @Transactional(readOnly = true)
    public List<RebacNamespace> listNamespaces() { return namespaces.findAll(); }

    @Transactional(readOnly = true)
    public RebacNamespace getNamespace(String name) {
        return namespaces.findById(name).orElseThrow(() -> new NotFoundException("Namespace not found: " + name));
    }

    // ---- tuples -------------------------------------------------------------------------------------

    @Transactional
    public RelationTuple writeTuple(TupleRequest r, Caller caller) {
        ObjectRef object = parseObject(r.object());
        SubjectRef subject = parseSubject(r.subject());
        NamespaceConfig ns = store.namespace(object.type())
                .orElseThrow(() -> new BadRequestException("unknown namespace '" + object.type() + "'"));
        if (ns.rewrites(r.relation()).isEmpty()) {
            throw new BadRequestException("namespace '" + object.type() + "' has no relation '" + r.relation() + "'");
        }
        if (!ns.allowsDirectTuples(r.relation())) {
            throw new BadRequestException("relation '" + r.relation() + "' is computed only; it cannot be assigned directly");
        }
        if (tuples.findByObjectTypeAndObjectIdAndRelationAndSubjectTypeAndSubjectIdAndSubjectRelation(
                object.type(), object.id(), r.relation(), subject.type(), subject.id(), subject.relation()).isPresent()) {
            throw new ConflictException("tuple already exists");
        }
        return tuples.save(new RelationTuple(object.type(), object.id(), r.relation(),
                subject.type(), subject.id(), subject.relation(), caller.username()));
    }

    @Transactional
    public void deleteTuple(TupleRequest r) {
        ObjectRef object = parseObject(r.object());
        SubjectRef subject = parseSubject(r.subject());
        RelationTuple t = tuples.findByObjectTypeAndObjectIdAndRelationAndSubjectTypeAndSubjectIdAndSubjectRelation(
                        object.type(), object.id(), r.relation(), subject.type(), subject.id(), subject.relation())
                .orElseThrow(() -> new NotFoundException("tuple not found"));
        tuples.delete(t);
    }

    @Transactional(readOnly = true)
    public List<RelationTuple> listTuples(String objectType, int limit) {
        return tuples.findByObjectTypeOrderByObjectIdAscRelationAsc(objectType, PageRequest.of(0, limit));
    }

    // ---- queries ------------------------------------------------------------------------------------

    /**
     * Same identity rule as /authorize: ADMIN and AUTHZ_SERVICE may ask about anyone; everyone else only
     * about "user:&lt;their own username&gt;". Every check is written to the audit chain (kind REBAC).
     */
    @Transactional
    public CheckResponse check(CheckRequest r, Caller caller) {
        SubjectRef subject = parseSubject(r.subject());
        requireSelfOrPrivileged(subject, caller);
        CheckResult result = new RebacEvaluator(store).check(parseObject(r.object()), r.relation(), subject);

        UUID decisionId = UUID.randomUUID();
        String reason = result.allowed() ? String.join(" ; ", result.proof()) : "no relationship path";
        audit.record(decisionId, AuditService.KIND_REBAC, Map.of("id", subject.toString()),
                Map.of("object", r.object()), r.relation(), result.allowed(), truncate(reason, 2000));
        return new CheckResponse(result.allowed(), result.proof(), decisionId);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> expand(String object, String relation) {
        return new RebacEvaluator(store).expand(parseObject(object), relation);
    }

    @Transactional(readOnly = true)
    public ListObjectsResponse listObjects(ListObjectsRequest r, Caller caller) {
        SubjectRef subject = parseSubject(r.subject());
        requireSelfOrPrivileged(subject, caller);
        int limit = r.limit() == null ? 100 : r.limit();
        List<String> candidates = tuples.findObjectIds(r.objectType(), PageRequest.of(0, MAX_CANDIDATES + 1));
        if (candidates.size() > MAX_CANDIDATES) {
            throw new BadRequestException("too many candidate objects of type '" + r.objectType() + "' (> " + MAX_CANDIDATES + ")");
        }
        List<String> found = new RebacEvaluator(store).listObjects(candidates, r.objectType(), r.relation(), subject, limit + 1);
        boolean truncated = found.size() > limit;
        return new ListObjectsResponse(truncated ? found.subList(0, limit) : found, truncated);
    }

    // ---- helpers ------------------------------------------------------------------------------------

    private static void requireSelfOrPrivileged(SubjectRef subject, Caller caller) {
        if (caller.mayQueryAnySubject()) {
            return;
        }
        boolean self = subject.type().equals("user") && !subject.isUserset()
                && (subject.id().equals(caller.username()) || subject.id().equals(caller.subject()));
        if (!self) {
            throw new ForbiddenException("You may only query your own subject (user:" + caller.username() + ")");
        }
    }

    static ObjectRef parseObject(String s) {
        Matcher m = OBJECT.matcher(s);
        if (!m.matches()) {
            throw new BadRequestException("object must look like type:id (got '" + abbreviate(s) + "')");
        }
        return new ObjectRef(m.group(1), m.group(2));
    }

    static SubjectRef parseSubject(String s) {
        Matcher m = SUBJECT.matcher(s);
        if (!m.matches()) {
            throw new BadRequestException("subject must look like type:id or type:id#relation (got '" + abbreviate(s) + "')");
        }
        return new SubjectRef(m.group(1), m.group(2), m.group(3) == null ? "" : m.group(3));
    }

    private static String abbreviate(String s) { return truncate(s, 60); }

    private static String truncate(String s, int max) { return s.length() <= max ? s : s.substring(0, max); }
}
