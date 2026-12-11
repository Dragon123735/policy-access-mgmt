package com.example.pac.web;

import com.example.pac.dto.Dtos.LoginRequest;
import com.example.pac.dto.Dtos.LoginResponse;
import com.example.pac.exception.Exceptions.UnauthorizedException;
import com.example.pac.security.DemoUserService;
import com.example.pac.security.JwtService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication")
public class AuthController {

    private final DemoUserService users;
    private final JwtService jwt;

    public AuthController(DemoUserService users, JwtService jwt) {
        this.users = users;
        this.jwt = jwt;
    }

    @PostMapping("/login")
    @Operation(summary = "Exchange username/password for a JWT (public endpoint)")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
        // Same message for unknown user and wrong password: no account enumeration.
        Set<String> roles = users.authenticate(request.username(), request.password())
                .orElseThrow(() -> new UnauthorizedException("Invalid username or password"));
        return new LoginResponse(jwt.issue(request.username(), roles), "Bearer", jwt.ttlSeconds(),
                new TreeSet<>(roles).stream().toList());
    }
}
