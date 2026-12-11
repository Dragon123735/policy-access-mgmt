package com.example.pac.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/** Token-bucket limit applied per caller on POST /api/v1/authorize. */
@ConfigurationProperties(prefix = "app.rate-limit")
public record RateLimitProperties(@DefaultValue("60") int capacity, @DefaultValue("1m") Duration window) {}
