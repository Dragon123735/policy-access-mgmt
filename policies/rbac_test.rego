package authz_test

import data.authz
import rego.v1

# Unit tests for rbac.rego. Run with scripts/rego-test.sh (also in CI).

test_default_is_deny_for_empty_input if {
	not authz.allow with input as {}
}

test_default_is_deny_for_unknown_role if {
	not authz.allow with input as {"subject": {"roles": ["GUEST"]}, "action": "read"}
}

test_default_is_deny_without_roles if {
	not authz.allow with input as {"subject": {"id": "x"}, "action": "read"}
}

test_admin_may_do_anything if {
	every action in ["read", "write", "delete", "approve", "anything-at-all"] {
		authz.allow with input as {"subject": {"roles": ["ADMIN"]}, "action": action}
	}
}

test_user_may_read if {
	authz.allow with input as {"subject": {"roles": ["USER"]}, "action": "read"}
}

test_user_may_not_write_or_delete if {
	every action in ["write", "delete", "update", "READ"] {
		not authz.allow with input as {"subject": {"roles": ["USER"]}, "action": action}
	}
}

test_role_match_is_exact_and_case_sensitive if {
	not authz.allow with input as {"subject": {"roles": ["admin"]}, "action": "delete"}
	not authz.allow with input as {"subject": {"roles": ["ADMINISTRATOR"]}, "action": "delete"}
}

test_roles_as_a_string_is_not_a_role_list if {
	not authz.allow with input as {"subject": {"roles": "ADMIN"}, "action": "delete"}
}

test_reasons_explain_the_grant if {
	authz.reasons == {"role ADMIN permits any action", "role USER permits read"} with input as {
		"subject": {"roles": ["ADMIN", "USER"]},
		"action": "read",
	}
	authz.reasons == {"role USER permits read"} with input as {"subject": {"roles": ["USER"]}, "action": "read"}
}

test_no_reasons_when_denied if {
	count(authz.reasons) == 0 with input as {"subject": {"roles": ["GUEST"]}, "action": "read"}
}
