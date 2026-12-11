package com.example.pac.web;

import com.example.pac.dto.Dtos.AuthorizeRequest;
import com.example.pac.dto.Dtos.AuthorizeResponse;
import com.example.pac.security.Caller;
import com.example.pac.service.AuthorizationService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/authorize")
@Tag(name = "Authorization")
@SecurityRequirement(name = "bearerAuth")
public class AuthorizeController {

    private final AuthorizationService service;

    public AuthorizeController(AuthorizationService service) {
        this.service = service;
    }

    @PostMapping
    @Operation(summary = "Evaluate data.authz for a subject/resource/action (rate limited). "
            + "USERs may only query themselves (subject derived from the token); ADMIN and AUTHZ_SERVICE may query anyone.")
    public AuthorizeResponse authorize(@Valid @RequestBody AuthorizeRequest request, Authentication authentication) {
        return service.authorize(request, Caller.from(authentication));
    }
}
