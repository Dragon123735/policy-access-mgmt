package com.example.pac.web;

import com.example.pac.dto.Dtos.ApiError;
import com.example.pac.exception.Exceptions.BadRequestException;
import com.example.pac.exception.Exceptions.ConflictException;
import com.example.pac.exception.Exceptions.InvalidPolicyException;
import com.example.pac.exception.Exceptions.NotFoundException;
import com.example.pac.exception.Exceptions.PolicyEngineUnavailableException;
import com.example.pac.exception.Exceptions.ForbiddenException;
import java.time.Instant;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.MessageSourceResolvable;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Single place that turns exceptions into a uniform {@link ApiError} body.
 * Extending ResponseEntityExceptionHandler covers all standard Spring MVC errors
 * (404, 405, malformed JSON, type mismatch...); we only re-shape the body.
 * Unexpected errors never leak internals: details go to the log, not the client.
 */
@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(NotFoundException.class)
    ResponseEntity<Object> notFound(NotFoundException e) { return body(HttpStatus.NOT_FOUND, e.getMessage(), List.of()); }

    @ExceptionHandler(BadRequestException.class)
    ResponseEntity<Object> badRequest(BadRequestException e) { return body(HttpStatus.BAD_REQUEST, e.getMessage(), List.of()); }

    @ExceptionHandler(ConflictException.class)
    ResponseEntity<Object> conflict(ConflictException e) { return body(HttpStatus.CONFLICT, e.getMessage(), List.of()); }

    @ExceptionHandler(ForbiddenException.class)
    ResponseEntity<Object> forbidden(ForbiddenException e) { return body(HttpStatus.FORBIDDEN, e.getMessage(), List.of()); }

    @ExceptionHandler(InvalidPolicyException.class)
    ResponseEntity<Object> invalidPolicy(InvalidPolicyException e) {
        return body(HttpStatus.BAD_REQUEST, "Policy rejected by OPA", List.of(e.getMessage()));
    }

    @ExceptionHandler(PolicyEngineUnavailableException.class)
    ResponseEntity<Object> engineDown(PolicyEngineUnavailableException e) {
        log.error("Policy engine unavailable", e);
        return body(HttpStatus.SERVICE_UNAVAILABLE, "Policy engine unavailable; request denied (fail closed)", List.of());
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<Object> unexpected(Exception e) {
        log.error("Unhandled exception", e);
        return body(HttpStatus.INTERNAL_SERVER_ERROR, "Internal server error", List.of());
    }

    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(
            MethodArgumentNotValidException ex, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        List<String> details = ex.getBindingResult().getFieldErrors().stream()
                .map(f -> f.getField() + ": " + f.getDefaultMessage())
                .toList();
        return body(HttpStatus.BAD_REQUEST, "Validation failed", details);
    }

    @Override
    protected ResponseEntity<Object> handleHandlerMethodValidationException(
            HandlerMethodValidationException ex, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        List<String> details = ex.getAllErrors().stream().map(MessageSourceResolvable::getDefaultMessage).toList();
        return body(HttpStatus.BAD_REQUEST, "Validation failed", details);
    }

    /** Fallback for every other standard MVC exception: keep Spring's status, use our body shape. */
    @Override
    protected ResponseEntity<Object> handleExceptionInternal(
            Exception ex, Object body, HttpHeaders headers, HttpStatusCode statusCode, WebRequest request) {
        HttpStatus status = HttpStatus.resolve(statusCode.value());
        String reason = status != null ? status.getReasonPhrase() : "Error";
        ApiError error = new ApiError(Instant.now(), statusCode.value(), reason, reason, List.of());
        return ResponseEntity.status(statusCode).headers(headers).body(error);
    }

    private static ResponseEntity<Object> body(HttpStatus status, String message, List<String> details) {
        return ResponseEntity.status(status)
                .body(new ApiError(Instant.now(), status.value(), status.getReasonPhrase(), message, details));
    }
}
