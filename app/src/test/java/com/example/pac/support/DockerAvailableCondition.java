package com.example.pac.support;

import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtensionContext;

/**
 * Skips (instead of failing) integration tests when no Docker daemon is reachable.
 * Registered with @ExtendWith on the abstract base class: unlike @EnabledIf, @ExtendWith is
 * inherited by subclasses.
 */
public class DockerAvailableCondition implements ExecutionCondition {

    @Override
    public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
        return DockerSupport.available()
                ? ConditionEvaluationResult.enabled("Docker is available")
                : ConditionEvaluationResult.disabled("Docker is not available; skipping integration tests");
    }
}
