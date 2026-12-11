package authz

import rego.v1

# Deny by default. This is the ONLY `default allow` in package authz;
# other policy files in the package just add more `allow` rules.
default allow := false

# RBAC: ADMIN may perform any action.
allow if "ADMIN" in input.subject.roles

# RBAC: USER may only read.
allow if {
	"USER" in input.subject.roles
	input.action == "read"
}

# Human-readable explanations, surfaced as the `reason` of the decision.
reasons contains "role ADMIN permits any action" if "ADMIN" in input.subject.roles

reasons contains "role USER permits read" if {
	"USER" in input.subject.roles
	input.action == "read"
}
