package com.example.pac.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Passwords for the two built-in demo users. Defaults match the spec (admin/admin, user/user);
 * override via DEMO_ADMIN_PASSWORD / DEMO_USER_PASSWORD. Hashed with BCrypt at startup.
 */
@ConfigurationProperties(prefix = "app.demo")
public record DemoUsersProperties(
        @DefaultValue("admin") String adminPassword, @DefaultValue("user") String userPassword) {}
