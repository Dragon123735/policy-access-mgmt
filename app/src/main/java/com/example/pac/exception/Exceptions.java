package com.example.pac.exception;

/** Domain exceptions; mapped to HTTP statuses in GlobalExceptionHandler. */
public final class Exceptions {

    private Exceptions() {}

    public static class NotFoundException extends RuntimeException {
        public NotFoundException(String message) { super(message); }
    }

    public static class ConflictException extends RuntimeException {
        public ConflictException(String message) { super(message); }
    }

    /** The request is well-formed JSON but semantically invalid (bad relation name, unknown namespace...). Maps to 400. */
    public static class BadRequestException extends RuntimeException {
        public BadRequestException(String message) { super(message); }
    }

    /** Authenticated caller asked for something their identity does not permit. Maps to 403. */
    public static class ForbiddenException extends RuntimeException {
        public ForbiddenException(String message) { super(message); }
    }

    /** OPA rejected the Rego (syntax/compile error). Maps to 400. */
    public static class InvalidPolicyException extends RuntimeException {
        public InvalidPolicyException(String message) { super(message); }
    }

    /** OPA unreachable or erroring. Authorization fails closed with 503. */
    public static class PolicyEngineUnavailableException extends RuntimeException {
        public PolicyEngineUnavailableException(String message, Throwable cause) { super(message, cause); }
    }
}
