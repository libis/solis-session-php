# The application's own rules: who may do what to a record, read from the
# record's ACL (its workspace and its grants) and the caller's principals.
#
# The library sends the caller as input.user. Its principals are
#   "anyone"                 everybody, signed in or not
#   "authenticated"          anybody signed in
#   "sub:<id>"               this person
#   "group:<name>"           a group they are in
#   "tenant:<workspace>"     a member of that workspace (only the token's own)
# and a grant names one of them as its agent:
#   {"agent": "tenant:libis", "actions": ["read"]}
package solis.layers.application

# Both defaults are required: the root reads this layer as a document.
default allow := false

default deny := false

acl := object.get(object.get(input, "resource", {}), "acl", {})

grants := object.get(acl, "grants", [])

# A grant to one of the caller's principals for this action.
granted if {
	some grant in grants
	grant.agent in input.user.principals
	input.action in grant.actions
}

public_read if {
	some grant in grants
	grant.agent == "anyone"
	"read" in grant.actions
}

# Read, edit and delete by grant.
allow if {
	input.action in {"read", "edit", "delete"}
	granted
}

# Members of the workspace create records.
allow if {
	input.action == "create"
	input.user.tenant_member == true
}

# An admin of this application manages every record of their own workspace.
allow if {
	input.action in {"read", "edit", "delete"}
	"admin" in object.get(input.user.roles_by_application, input.context.service, [])
	input.user.tenant_member == true
	acl.tenant == input.user.tenant
}

# Records stay in their workspace, unless anyone may read them.
deny if {
	input.action == "read"
	acl.tenant != input.user.tenant
	not public_read
}

# Nobody changes another workspace's records, whatever the grants say.
deny if {
	input.action in {"edit", "delete"}
	acl.tenant != input.user.tenant
}
