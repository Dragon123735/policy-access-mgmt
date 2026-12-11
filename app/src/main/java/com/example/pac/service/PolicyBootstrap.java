package com.example.pac.service;

import com.example.pac.config.OpaProperties;
import com.example.pac.domain.Policy;
import com.example.pac.opa.PolicyEngine;
import com.example.pac.repository.PolicyRepository;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;

/**
 * On startup: (1) seed the sample Rego policies if the table is empty, (2) load all stored
 * policies into OPA. OPA may still be booting, so connectivity is retried before giving up.
 * Failure to reach OPA does not stop the app; /authorize then fails closed with 503.
 */
@Component
public class PolicyBootstrap implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(PolicyBootstrap.class);
    private static final int MAX_ATTEMPTS = 15;
    private static final long WAIT_MS = 2000;

    private final PolicyRepository repository;
    private final PolicyService policyService;
    private final PolicyEngine engine;
    private final OpaProperties props;

    public PolicyBootstrap(PolicyRepository repository, PolicyService policyService,
                           PolicyEngine engine, OpaProperties props) {
        this.repository = repository;
        this.policyService = policyService;
        this.engine = engine;
        this.props = props;
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        if (props.seedSamplePolicies() && repository.count() == 0) {
            seedSamples();
        }
        if (props.syncOnStartup()) {
            syncWithRetry();
        }
    }

    private void seedSamples() throws IOException {
        Resource[] samples = new PathMatchingResourcePatternResolver().getResources("classpath:sample-policies/*.rego");
        for (Resource r : samples) {
            String filename = r.getFilename() == null ? "sample.rego" : r.getFilename();
            String name = filename.replaceFirst("\\.rego$", "");
            String rego = new String(r.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            repository.save(new Policy(name, "Sample policy seeded from " + filename, rego));
            log.info("Seeded sample policy '{}'", name);
        }
    }

    private void syncWithRetry() throws InterruptedException {
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            try {
                // Probe with a harmless evaluation so we only sync once OPA answers.
                engine.evaluate(java.util.Map.of("subject", java.util.Map.of(), "resource", java.util.Map.of(),
                        "action", "ping", "context", java.util.Map.of()));
            } catch (RuntimeException e) {
                log.warn("OPA not reachable yet (attempt {}/{})", attempt, MAX_ATTEMPTS);
                Thread.sleep(WAIT_MS);
                continue;
            }
            int n = policyService.syncAllToEngine();
            log.info("Synced {} policies to OPA", n);
            return;
        }
        log.error("Could not reach OPA after {} attempts; policies were NOT synced", MAX_ATTEMPTS);
    }
}
