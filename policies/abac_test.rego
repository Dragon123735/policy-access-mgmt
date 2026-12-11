package authz_test

import data.authz
import rego.v1

# Unit tests for abac.rego (department-based read access).

test_same_department_may_read if {
	authz.allow with input as {
		"subject": {"id": "u", "roles": [], "department": "eng"},
		"resource": {"department": "eng"},
		"action": "read",
	}
}

test_other_department_may_not_read if {
	not authz.allow with input as {
		"subject": {"id": "u", "roles": [], "department": "eng"},
		"resource": {"department": "finance"},
		"action": "read",
	}
}

test_same_department_does_not_allow_writes if {
	every action in ["write", "delete"] {
		not authz.allow with input as {
			"subject": {"id": "u", "roles": [], "department": "eng"},
			"resource": {"department": "eng"},
			"action": action,
		}
	}
}

test_missing_department_on_both_sides_is_not_a_match if {
	not authz.allow with input as {"subject": {"id": "u", "roles": []}, "resource": {}, "action": "read"}
}

test_missing_department_on_one_side_is_not_a_match if {
	not authz.allow with input as {"subject": {"id": "u", "roles": [], "department": "eng"}, "resource": {}, "action": "read"}
	not authz.allow with input as {"subject": {"id": "u", "roles": []}, "resource": {"department": "eng"}, "action": "read"}
}

test_null_departments_are_not_a_match if {
	not authz.allow with input as {
		"subject": {"id": "u", "roles": [], "department": null},
		"resource": {"department": null},
		"action": "read",
	}
}

test_department_comparison_is_case_sensitive if {
	not authz.allow with input as {
		"subject": {"id": "u", "roles": [], "department": "Eng"},
		"resource": {"department": "eng"},
		"action": "read",
	}
}

test_abac_reason_is_reported if {
	"subject and resource share a department (read)" in authz.reasons with input as {
		"subject": {"department": "eng"},
		"resource": {"department": "eng"},
		"action": "read",
	}
}

# RBAC and ABAC combine additively: either path is enough.
test_rbac_and_abac_are_additive if {
	authz.allow with input as {
		"subject": {"roles": ["ADMIN"], "department": "eng"},
		"resource": {"department": "finance"},
		"action": "delete",
	}
}

test_empty_string_departments_are_not_a_match if {
	not authz.allow with input as {
		"subject": {"id": "u", "roles": [], "department": ""},
		"resource": {"department": ""},
		"action": "read",
	}
}

test_non_string_departments_are_not_a_match if {
	not authz.allow with input as {
		"subject": {"id": "u", "roles": [], "department": 7},
		"resource": {"department": 7},
		"action": "read",
	}
}
