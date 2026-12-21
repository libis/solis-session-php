# opa test policy tests   (or: docker compose run --rm test)
package solis.decision_test

import data.solis.decision.decision

jane := {
	"sub": "u-jane", "tenant": "libis", "authenticated": true, "tenant_member": true,
	"roles_by_application": {"records": ["editor"]},
	"principals": ["anyone", "authenticated", "sub:u-jane", "tenant:libis"],
}

admin := object.union(jane, {
	"sub": "u-admin",
	"roles_by_application": {"records": ["admin"]},
	"principals": ["anyone", "authenticated", "sub:u-admin", "tenant:libis"],
})

nobody := {
	"sub": null, "tenant": null, "authenticated": false, "tenant_member": false,
	"roles_by_application": {}, "principals": ["anyone"],
}

record(tenant, grants) := {"type": "record", "acl": {"tenant": tenant, "grants": grants}}

public := record("libis", [{"agent": "anyone", "actions": ["read"]}])

internal := record("libis", [{"agent": "tenant:libis", "actions": ["read"]}])

janes := record("libis", [{"agent": "sub:u-jane", "actions": ["read", "edit", "delete"]}])

kadoc := record("kadoc", [{"agent": "tenant:kadoc", "actions": ["read"]}])

ask(user, action, resource) := d if {
	d := decision with input as {
		"user": user, "action": action, "resource": resource,
		"context": {"service": "records"},
	}
}

test_anyone_reads_public if ask(nobody, "read", public).allow

test_nobody_cannot_read_internal if {
	d := ask(nobody, "read", internal)
	not d.allow
	d.deny_layers == {"application"}
	d.reason == "denied by application"
}

test_member_reads_internal if ask(jane, "read", internal).allow

test_owner_edits if ask(jane, "edit", janes).allow

test_member_cannot_edit_without_grant if {
	d := ask(jane, "edit", internal)
	not d.allow
	d.reason == "no rule allows edit on record"
}

test_admin_edits_own_workspace if ask(admin, "edit", internal).allow

test_other_workspace_hidden if not ask(admin, "read", kadoc).allow

test_other_workspace_never_changed if {
	granted := record("kadoc", [{"agent": "sub:u-jane", "actions": ["edit"]}])
	not ask(jane, "edit", granted).allow
}

test_member_creates if ask(jane, "create", record("libis", [])).allow

test_nobody_cannot_create if not ask(nobody, "create", record("libis", [])).allow

test_absent_fields_reported if ask(jane, "read", {"type": "record"}).absent_fields == {"acl"}
