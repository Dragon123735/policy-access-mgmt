package com.example.pac.audit;

import com.example.pac.config.AuditProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * The cryptography of the audit chain.
 *
 * <pre>
 *   hash(n) = HMAC-SHA256( key, hash(n-1) + "\n" + canonical(entry n) )
 * </pre>
 * Editing, deleting, inserting or reordering any entry changes every later hash, and without the key
 * an attacker cannot recompute them.
 *
 * <p><b>Canonical form.</b> The entry is stored in PostgreSQL {@code jsonb}, which re-orders keys and
 * normalises numbers, so hashing "whatever JSON we wrote" would fail verification. Instead the
 * canonical form sorts object keys, renders numbers via {@code BigDecimal.toPlainString()} (so
 * {@code 1.0}, {@code 1} and {@code 1e0} agree) and uses fixed field names. It is computed from the
 * parsed values both when writing and when verifying, so a jsonb round-trip cannot change it.
 */
@Component
public class AuditChain {

    public static final String GENESIS = "0".repeat(64);

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final byte[] key;

    public AuditChain(AuditProperties props) {
        this.key = props.hmacKey().getBytes(StandardCharsets.UTF_8);
    }

    public String canonical(long seq, UUID decisionId, Instant timestamp, String kind,
                            Map<String, Object> subject, Map<String, Object> resource,
                            String action, boolean allowed, String reason) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"action\":").append(quote(action))
          .append(",\"allowed\":").append(allowed)
          .append(",\"decision_id\":").append(quote(decisionId.toString()))
          .append(",\"kind\":").append(quote(kind))
          .append(",\"reason\":").append(reason == null ? "null" : quote(reason))
          .append(",\"resource\":");
        write(MAPPER.valueToTree(resource), sb);
        sb.append(",\"seq\":").append(seq).append(",\"subject\":");
        write(MAPPER.valueToTree(subject), sb);
        sb.append(",\"timestamp\":").append(quote(timestamp.toString())).append('}');
        return sb.toString();
    }

    public String hash(String prevHash, String canonical) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update(prevHash.getBytes(StandardCharsets.UTF_8));
            mac.update((byte) '\n');
            return HexFormat.of().formatHex(mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    /** Constant-time comparison so verification does not leak how many leading characters matched. */
    public static boolean equal(String a, String b) {
        return a != null && b != null
                && java.security.MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    // ---- canonical JSON writer ------------------------------------------------------------------

    private static void write(JsonNode node, StringBuilder sb) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            sb.append("null");
        } else if (node.isObject()) {
            List<String> names = new ArrayList<>();
            for (Iterator<String> it = node.fieldNames(); it.hasNext(); ) {
                names.add(it.next());
            }
            Collections.sort(names);
            sb.append('{');
            for (int i = 0; i < names.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(quote(names.get(i))).append(':');
                write(node.get(names.get(i)), sb);
            }
            sb.append('}');
        } else if (node.isArray()) {
            sb.append('[');
            for (int i = 0; i < node.size(); i++) {
                if (i > 0) sb.append(',');
                write(node.get(i), sb);
            }
            sb.append(']');
        } else if (node.isNumber()) {
            BigDecimal d = node.decimalValue();
            sb.append(d.signum() == 0 ? "0" : d.stripTrailingZeros().toPlainString());
        } else if (node.isBoolean()) {
            sb.append(node.booleanValue());
        } else {
            sb.append(quote(node.asText()));
        }
    }

    private static String quote(String s) {
        try {
            return MAPPER.writeValueAsString(s);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
