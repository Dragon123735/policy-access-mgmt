package com.example.pac;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.pac.support.AbstractIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;

@TestPropertySource(properties = {"app.rate-limit.capacity=3", "app.rate-limit.window=1h"})
class RateLimitIntegrationTest extends AbstractIntegrationTest {

    private static final String BODY = "{\"subject\":{\"id\":\"user\"},\"resource\":{},\"action\":\"read\"}";

    @Test
    void authorizeIsThrottledPerUserAfterCapacityIsExhausted() throws Exception {
        String user = userToken();
        for (int i = 0; i < 3; i++) {
            mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, user)
                    .contentType(MediaType.APPLICATION_JSON).content(BODY)).andExpect(status().isOk());
        }
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, user)
                        .contentType(MediaType.APPLICATION_JSON).content(BODY))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));

        // A different caller has an independent budget.
        mvc.perform(post("/api/v1/authorize").header(HttpHeaders.AUTHORIZATION, adminToken())
                .contentType(MediaType.APPLICATION_JSON).content(BODY)).andExpect(status().isOk()); // admin may query any subject
    }
}
