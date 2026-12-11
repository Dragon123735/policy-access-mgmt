package authz

import rego.v1

# ABAC: a subject may read resources that belong to their own department.
# Rules are additive with rbac.rego: access is granted if ANY allow rule matches.
allow if {
	input.action == "read"
	input.subject.department == input.resource.department
}

reasons contains "subject and resource share a department (read)" if {
	input.action == "read"
	input.subject.department == input.resource.department
}
