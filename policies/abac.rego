package authz

import rego.v1

# ABAC: a subject may read resources that belong to their own department.
# Rules are additive with rbac.rego: access is granted if ANY allow rule matches.
#
# Both departments must be real (non-empty) strings. Without that check, two missing/null/empty
# departments would compare equal and silently grant access (caught by abac_test.rego).
same_department if {
	is_string(input.subject.department)
	input.subject.department != ""
	input.subject.department == input.resource.department
}

allow if {
	input.action == "read"
	same_department
}

reasons contains "subject and resource share a department (read)" if {
	input.action == "read"
	same_department
}
