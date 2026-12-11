package com.example.pac.opa;

import com.example.pac.config.OpaProperties;
import com.example.pac.exception.Exceptions.PolicyEngineUnavailableException;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.web.client.RestClient;

@Configuration
public class OpaConfig {

    /** The OPA that makes real decisions. */
    @Bean
    @Primary
    PolicyEngine policyEngine(RestClient.Builder builder, OpaProperties props, SslBundles ssl) {
        return new OpaPolicyEngine(builder, props.url(), props, ssl);
    }

    /**
     * A second OPA that is only ever used to compile and replay CANDIDATE policies, so experiments can
     * never affect live decisions. Without a configured URL the bean refuses every call (it must never
     * fall back to the live instance).
     */
    @Bean("sandboxPolicyEngine")
    PolicyEngine sandboxPolicyEngine(RestClient.Builder builder, OpaProperties props, SslBundles ssl) {
        if (props.sandboxUrl() == null || props.sandboxUrl().isBlank()) {
            return new DisabledEngine();
        }
        return new OpaPolicyEngine(builder, props.sandboxUrl(), props, ssl);
    }

    static final class DisabledEngine implements PolicyEngine {
        private static PolicyEngineUnavailableException off() {
            return new PolicyEngineUnavailableException("sandbox OPA is not configured (app.opa.sandbox-url)", null);
        }
        @Override public Decision evaluate(Map<String, Object> input) { throw off(); }
        @Override public void putPolicy(String id, String regoCode) { throw off(); }
        @Override public void deletePolicy(String id) { throw off(); }
        @Override public Set<String> listPolicyIds() { throw off(); }
    }
}
