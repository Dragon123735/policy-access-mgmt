package com.example.pac.security;

import com.example.pac.config.DemoUsersProperties;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * In-memory demo user store (admin / user). Passwords are BCrypt-hashed at startup and plaintext
 * is never retained. A real deployment would delegate to an IdP (OIDC) instead.
 */
@Service
public class DemoUserService {

    private record Account(String passwordHash, Set<String> roles) {}

    private final PasswordEncoder encoder;
    private final Map<String, Account> accounts;
    /** Compared against when the username is unknown, to keep response timing uniform. */
    private final String dummyHash;

    public DemoUserService(PasswordEncoder encoder, DemoUsersProperties props) {
        this.encoder = encoder;
        this.accounts = Map.of(
                "admin", new Account(encoder.encode(props.adminPassword()), Set.of("ADMIN", "USER")),
                "user", new Account(encoder.encode(props.userPassword()), Set.of("USER")));
        this.dummyHash = encoder.encode("not-a-real-password");
    }

    /** @return the user's roles if the credentials are valid, otherwise empty. */
    public Optional<Set<String>> authenticate(String username, String password) {
        Account account = accounts.get(username);
        boolean ok = encoder.matches(password, account != null ? account.passwordHash() : dummyHash);
        return ok && account != null ? Optional.of(account.roles()) : Optional.empty();
    }
}
