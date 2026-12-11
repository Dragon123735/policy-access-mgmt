package com.example.pac.opa;

import java.util.Map;

/**
 * Port to the policy decision point. Services depend on this interface (not on OPA/HTTP),
 * which keeps them unit-testable and lets the engine be swapped.
 */
public interface PolicyEngine {

    /** Evaluates data.<package> for the given input. Fails closed via PolicyEngineUnavailableException. */
    Decision evaluate(Map<String, Object> input);

    /** Creates or replaces a policy module. Throws InvalidPolicyException if the Rego is rejected. */
    void putPolicy(String id, String regoCode);

    /** Removes a policy module; a missing module is not an error. */
    void deletePolicy(String id);

    record Decision(boolean allowed, String reason) {}
}
