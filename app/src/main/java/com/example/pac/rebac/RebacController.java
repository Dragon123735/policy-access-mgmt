package com.example.pac.rebac;

import com.example.pac.rebac.RebacDtos.CheckRequest;
import com.example.pac.rebac.RebacDtos.CheckResponse;
import com.example.pac.rebac.RebacDtos.ExpandRequest;
import com.example.pac.rebac.RebacDtos.ListObjectsRequest;
import com.example.pac.rebac.RebacDtos.ListObjectsResponse;
import com.example.pac.rebac.RebacDtos.NamespaceRequest;
import com.example.pac.rebac.RebacDtos.NamespaceResponse;
import com.example.pac.rebac.RebacDtos.TupleRequest;
import com.example.pac.rebac.RebacDtos.TupleResponse;
import com.example.pac.security.Caller;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Pattern;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Relationship-based access control. Schema/tuple management and expand are ADMIN-only (SecurityConfig);
 * check and list-objects are open to any authenticated caller but restricted to their own subject
 * unless they are ADMIN or AUTHZ_SERVICE (enforced in RebacService).
 */
@RestController
@RequestMapping("/api/v1/rebac")
@Tag(name = "ReBAC")
@SecurityRequirement(name = "bearerAuth")
public class RebacController {

    private final RebacService service;

    public RebacController(RebacService service) {
        this.service = service;
    }

    @PutMapping("/namespaces/{name}")
    @Operation(summary = "Create/replace the schema (relations + rewrites) for an object type (admin)")
    public NamespaceResponse putNamespace(@PathVariable @Pattern(regexp = "[a-z][a-z0-9_]{0,63}") String name,
                                          @Valid @RequestBody NamespaceRequest request, Authentication auth) {
        return NamespaceResponse.from(service.putNamespace(name, request.config(), Caller.from(auth)));
    }

    @GetMapping("/namespaces")
    @Operation(summary = "List schemas (admin)")
    public List<NamespaceResponse> namespaces() {
        return service.listNamespaces().stream().map(NamespaceResponse::from).toList();
    }

    @PostMapping("/tuples")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Write a relationship tuple object#relation@subject (admin)")
    public TupleResponse writeTuple(@Valid @RequestBody TupleRequest request, Authentication auth) {
        return TupleResponse.from(service.writeTuple(request, Caller.from(auth)));
    }

    @DeleteMapping("/tuples")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Delete a relationship tuple (admin)")
    public void deleteTuple(@Valid @RequestBody TupleRequest request) {
        service.deleteTuple(request);
    }

    @GetMapping("/tuples")
    @Operation(summary = "List tuples of an object type (admin)")
    public List<TupleResponse> tuples(@RequestParam @Pattern(regexp = "[a-z][a-z0-9_]{0,63}") String objectType,
                                      @RequestParam(defaultValue = "100") @Min(1) @Max(1000) int limit) {
        return service.listTuples(objectType, limit).stream().map(TupleResponse::from).toList();
    }

    @PostMapping("/check")
    @Operation(summary = "Does subject hold relation on object? Returns the proof path. Audited.")
    public CheckResponse check(@Valid @RequestBody CheckRequest request, Authentication auth) {
        return service.check(request, Caller.from(auth));
    }

    @PostMapping("/expand")
    @Operation(summary = "Who holds relation on object, and why (admin)")
    public Map<String, Object> expand(@Valid @RequestBody ExpandRequest request) {
        return service.expand(request.object(), request.relation());
    }

    @PostMapping("/list-objects")
    @Operation(summary = "Which objects of a type does the subject hold relation on?")
    public ListObjectsResponse listObjects(@Valid @RequestBody ListObjectsRequest request, Authentication auth) {
        return service.listObjects(request, Caller.from(auth));
    }
}
