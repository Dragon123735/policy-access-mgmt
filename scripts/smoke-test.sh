#!/usr/bin/env bash
# End-to-end smoke test against a RUNNING stack (docker compose up). Exercises the real Keycloak, OPA,
# sandbox OPA and PostgreSQL. Re-runnable: every object it creates has a unique name and is cleaned up.
# Needs: bash, curl, python3, docker (for the audit-tamper demo). Exit code 0 only if every check passed.
set -uo pipefail
API="${API:-http://localhost:8080}"
KC="${KC:-http://localhost:8180/realms/pac/protocol/openid-connect/token}"
PROJECT="${COMPOSE_PROJECT:-policy-access-mgmt}"
RUN="$(date +%s)"
PASS=0; FAIL=0

ok()   { PASS=$((PASS+1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check() { # check <description> <expected> <actual>
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$2', got '$3'"; fi
}
jget() { python3 -c 'import json,sys
d=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d=d[int(k)] if isinstance(d,list) else d.get(k) if isinstance(d,dict) else None
print("" if d is None else (str(d).lower() if isinstance(d,bool) else d))' "$1" 2>/dev/null; }

token() { curl -s "$KC" -d grant_type=password -d client_id=pac-cli -d "username=$1" -d "password=$1" | jget access_token; }
# call <token> <method> <path> [json-body] -> sets BODY and CODE
call() {
  local out; out=$(curl -s -w '\n%{http_code}' -X "$2" "$API$3" -H "Authorization: Bearer $1" \
      ${4:+-H 'Content-Type: application/json' -d "$4"})
  CODE="${out##*$'\n'}"; BODY="${out%$'\n'*}"
}

echo "== tokens"
ADMIN=$(token admin); ADMIN2=$(token admin2); USER=$(token user)
[ -n "$ADMIN" ] && [ -n "$ADMIN2" ] && [ -n "$USER" ] && ok "obtained tokens for admin, admin2, user" || { bad "could not obtain tokens (is the stack up?)"; exit 1; }

echo "== authorization (RBAC / ABAC, real OPA)"
call "$USER" POST /api/v1/authorize '{"subject":{"id":"user"},"resource":{"type":"doc"},"action":"read"}'
check "USER may read" true "$(echo "$BODY" | jget allowed)"
call "$USER" POST /api/v1/authorize '{"subject":{"id":"user"},"resource":{"type":"doc"},"action":"write"}'
check "USER may not write (default deny)" false "$(echo "$BODY" | jget allowed)"
call "$USER" POST /api/v1/authorize '{"subject":{"id":"user","roles":["ADMIN"]},"resource":{},"action":"delete"}'
check "claiming ADMIN in the body does not help" false "$(echo "$BODY" | jget allowed)"
call "$USER" POST /api/v1/authorize '{"subject":{"id":"someone-else"},"resource":{},"action":"read"}'
check "USER cannot query another subject (403)" 403 "$CODE"
call "$ADMIN" POST /api/v1/authorize '{"subject":{"id":"x","roles":[],"department":null},"resource":{"department":null},"action":"read"}'
check "null == null department no longer grants read (ABAC fix)" false "$(echo "$BODY" | jget allowed)"

echo "== access control on management endpoints"
call "$USER" GET /api/v1/policies;            check "USER on /policies -> 403" 403 "$CODE"
call "$USER" GET /api/v1/change-requests;     check "USER on /change-requests -> 403" 403 "$CODE"
call "$USER" GET /api/v1/audit/verify;        check "USER on /audit/verify -> 403" 403 "$CODE"
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$API/api/v1/policies"); check "no token -> 401" 401 "$CODE"

echo "== two-person rule"
NAME="smoke-$RUN"; REGO_A=$'package authz\nimport rego.v1\nallow if input.action == "smoke-'$RUN$'"'
BODY_A=$(python3 -c 'import json,sys;print(json.dumps({"name":sys.argv[1],"description":"smoke","rego_code":sys.argv[2]}))' "$NAME" "$REGO_A")
call "$ADMIN" POST /api/v1/policies "$BODY_A"
check "proposing a policy returns 202" 202 "$CODE"; CR1=$(echo "$BODY" | jget id)
check "request is PENDING" PENDING "$(echo "$BODY" | jget status)"
call "$ADMIN" GET /api/v1/policies; case "$BODY" in *"$NAME"*) bad "pending policy must not be live";; *) ok "pending policy is not live yet";; esac
call "$ADMIN" POST "/api/v1/change-requests/$CR1/approve"; check "admin cannot approve their own request (403)" 403 "$CODE"
call "$ADMIN2" POST "/api/v1/change-requests/$CR1/approve" '{"comment":"smoke"}'
check "a second admin approves (200)" 200 "$CODE"
PID=$(echo "$BODY" | jget policy_id)
call "$ADMIN2" POST "/api/v1/change-requests/$CR1/approve"; check "approving twice -> 409" 409 "$CODE"
call "$ADMIN" POST /api/v1/authorize "{\"subject\":{\"id\":\"x\",\"roles\":[]},\"resource\":{},\"action\":\"smoke-$RUN\"}"
check "approved policy is live in OPA" true "$(echo "$BODY" | jget allowed)"

echo "== invalid Rego is rejected before anyone is asked to approve it"
call "$ADMIN" POST /api/v1/policies '{"name":"bad-'$RUN'","description":"","rego_code":"package authz\nallow if {"}'
check "bad Rego -> 400" 400 "$CODE"
case "$BODY" in *"rego_parse_error"*|*"unexpected"*|*"eof"*) ok "response carries OPA's compile error";; *) bad "no OPA compile error in response" "$BODY";; esac

echo "== versioning, diff, rollback"
REGO_B=$'package authz\nimport rego.v1\nallow if input.action == "smoke-b-'$RUN$'"'
call "$ADMIN" PUT "/api/v1/policies/$PID" "$(python3 -c 'import json,sys;print(json.dumps({"name":sys.argv[1],"description":"v2","rego_code":sys.argv[2]}))' "$NAME" "$REGO_B")"
check "update returns 202" 202 "$CODE"; CR2=$(echo "$BODY" | jget id)
call "$ADMIN2" GET "/api/v1/change-requests/$CR2/diff"
case "$BODY" in *'"+ allow if input.action == \"smoke-b-'$RUN'\""'*|*"smoke-b-$RUN"*) ok "change request diff shows the proposed line";; *) bad "diff missing proposed line" "$BODY";; esac
call "$ADMIN2" POST "/api/v1/change-requests/$CR2/approve"; check "update approved" 200 "$CODE"
call "$ADMIN" GET "/api/v1/policies/$PID/versions"; check "two versions recorded" 2 "$(echo "$BODY" | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')"
call "$ADMIN" GET "/api/v1/policies/$PID/diff?from=1&to=2"; check "diff v1..v2 is 1 addition, 1 deletion" "1/1" "$(echo "$BODY" | python3 -c 'import json,sys;d=json.load(sys.stdin);print("%s/%s"%(d["additions"],d["deletions"]))')"
call "$ADMIN2" POST "/api/v1/policies/$PID/rollback" '{"target_version":1}'; check "rollback proposed (202)" 202 "$CODE"; CR3=$(echo "$BODY" | jget id)
call "$ADMIN" POST "/api/v1/change-requests/$CR3/approve"; check "rollback approved by the other admin" 200 "$CODE"
call "$ADMIN" GET "/api/v1/policies/$PID"
check "rollback created version 3" 3 "$(echo "$BODY" | jget version)"
check "...with version 1's content" "$REGO_A" "$(echo "$BODY" | jget rego_code)"

echo "== simulation against the audit history (real sandbox OPA)"
for i in 1 2 3; do call "$USER" POST /api/v1/authorize '{"subject":{"id":"user"},"resource":{"type":"doc"},"action":"write"}'; done
CAND=$'package authz\nimport rego.v1\nallow if input.action == "write"'
call "$ADMIN" POST /api/v1/policies/simulate "$(python3 -c 'import json,sys;print(json.dumps({"rego_code":sys.argv[1],"limit":50}))' "$CAND")"
check "simulate returns 200" 200 "$CODE"
NA=$(echo "$BODY" | jget newly_allowed)
[ "${NA:-0}" -ge 3 ] 2>/dev/null && ok "candidate allowing 'write' would flip >= 3 recent denials to allow (got $NA)" || bad "expected >=3 newly_allowed" "$BODY"
call "$USER" POST /api/v1/authorize '{"subject":{"id":"user"},"resource":{"type":"doc"},"action":"write"}'
check "simulation did NOT change live decisions (write still denied)" false "$(echo "$BODY" | jget allowed)"

echo "== relationship-based access control"
SCHEMA='{"config":{"relations":{"parent":{},"owner":{},"editor":{"union":[{"this":{}},{"computed_userset":{"relation":"owner"}}]},"viewer":{"union":[{"this":{}},{"computed_userset":{"relation":"editor"}},{"tuple_to_userset":{"tupleset":"parent","computed_userset":"viewer"}}]}}}}'
call "$ADMIN" PUT /api/v1/rebac/namespaces/smokedoc "$SCHEMA"; check "schema stored" 200 "$CODE"
call "$ADMIN" PUT /api/v1/rebac/namespaces/smokefolder '{"config":{"relations":{"viewer":{}}}}'; check "folder schema stored" 200 "$CODE"
call "$ADMIN" POST /api/v1/rebac/tuples "{\"object\":\"smokedoc:d$RUN\",\"relation\":\"parent\",\"subject\":\"smokefolder:f$RUN\"}"; check "parent tuple written" 201 "$CODE"
call "$ADMIN" POST /api/v1/rebac/tuples "{\"object\":\"smokefolder:f$RUN\",\"relation\":\"viewer\",\"subject\":\"user:user\"}"; check "folder viewer tuple written" 201 "$CODE"
call "$USER" POST /api/v1/rebac/check "{\"object\":\"smokedoc:d$RUN\",\"relation\":\"viewer\",\"subject\":\"user:user\"}"
check "access inherited through the parent folder" true "$(echo "$BODY" | jget allowed)"
call "$USER" POST /api/v1/rebac/check "{\"object\":\"smokedoc:d$RUN\",\"relation\":\"editor\",\"subject\":\"user:user\"}"
check "viewer does not imply editor" false "$(echo "$BODY" | jget allowed)"
call "$USER" POST /api/v1/rebac/check "{\"object\":\"smokedoc:d$RUN\",\"relation\":\"viewer\",\"subject\":\"user:admin\"}"
check "USER cannot check someone else (403)" 403 "$CODE"
call "$USER" POST /api/v1/rebac/tuples "{\"object\":\"smokedoc:x\",\"relation\":\"owner\",\"subject\":\"user:user\"}"
check "USER cannot write tuples (403)" 403 "$CODE"
call "$USER" POST /api/v1/rebac/list-objects '{"object_type":"smokedoc","relation":"viewer","subject":"user:user"}'
case "$BODY" in *"smokedoc:d$RUN"*) ok "list-objects finds the inherited document";; *) bad "list-objects missed it" "$BODY";; esac
call "$ADMIN" DELETE /api/v1/rebac/tuples "{\"object\":\"smokefolder:f$RUN\",\"relation\":\"viewer\",\"subject\":\"user:user\"}"; check "tuple deleted" 204 "$CODE"
call "$USER" POST /api/v1/rebac/check "{\"object\":\"smokedoc:d$RUN\",\"relation\":\"viewer\",\"subject\":\"user:user\"}"
check "revocation takes effect immediately" false "$(echo "$BODY" | jget allowed)"

echo "== tamper-evident audit log"
call "$ADMIN" GET /api/v1/audit/verify; check "chain verifies" true "$(echo "$BODY" | jget valid)"
call "$ADMIN" GET /api/v1/audit/head; HSEQ=$(echo "$BODY" | jget seq); HHASH=$(echo "$BODY" | jget hash)
PSQL() { docker compose -p "$PROJECT" exec -T postgres sh -c 'psql -q -U "$POSTGRES_USER" -d pac -v ON_ERROR_STOP=1' ; }
UPD_OUT=$(echo "update audit_logs set allowed = not allowed where seq = $((HSEQ-2));" | PSQL 2>&1 || true)
case "$UPD_OUT" in *"append-only"*) ok "database trigger refuses UPDATE on audit_logs";; *) bad "UPDATE on audit_logs was not blocked" "$UPD_OUT";; esac
# Simulate an attacker with DB superuser rights who disables the trigger, edits history, and covers nothing.
printf 'alter table audit_logs disable trigger audit_logs_immutable;\nupdate audit_logs set allowed = not allowed where seq = %s;\n' "$((HSEQ-2))" | PSQL
call "$ADMIN" GET /api/v1/audit/verify
check "edited entry is detected" false "$(echo "$BODY" | jget valid)"
echo "       reason: $(echo "$BODY" | jget reason)"
printf 'update audit_logs set allowed = not allowed where seq = %s;\nalter table audit_logs enable trigger audit_logs_immutable;\n' "$((HSEQ-2))" | PSQL
call "$ADMIN" GET "/api/v1/audit/verify?expected_seq=$HSEQ&expected_hash=$HHASH"
check "after undoing the edit the chain (and the old checkpoint) verify again" true "$(echo "$BODY" | jget valid)"
call "$ADMIN" GET "/api/v1/audit/verify?expected_seq=$((HSEQ+100000))&expected_hash=$HHASH"
check "a checkpoint beyond the log's end reports truncation" false "$(echo "$BODY" | jget valid)"

echo "== cleanup (policy deletion also needs two admins)"
call "$ADMIN" DELETE "/api/v1/policies/$PID"; check "delete proposed" 202 "$CODE"; CR4=$(echo "$BODY" | jget id)
call "$ADMIN2" POST "/api/v1/change-requests/$CR4/approve"; check "delete approved" 200 "$CODE"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
