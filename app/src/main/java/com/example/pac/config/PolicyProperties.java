package com.example.pac.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * @param twoPersonRule when true (default) a policy change only takes effect after a DIFFERENT admin approves
 *                      it. When false, changes are auto-approved by the requester (single-admin demos only).
 */
@ConfigurationProperties(prefix = "app.policy")
public record PolicyProperties(@DefaultValue("true") boolean twoPersonRule) {}
