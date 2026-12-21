# The composition root, in the shape solis-identity generates for an
# application's policy bundle (trimmed to one layer): every layer is a
# document with `allow` and `deny`; deny overrides, allows add up.
#
# The libraries ask for data.solis.decision.decision
# (POST /v1/data/solis/decision/decision {"input": …}).
package solis.decision

layers := {"application": data.solis.layers.application}

deny_layers := {name | some name, doc in layers; doc.deny == true}

allow_layers := {name | some name, doc in layers; doc.allow == true}

default allow := false

allow if {
	count(deny_layers) == 0
	count(allow_layers) > 0
}

# object.get, so a request without a resource still gets a decision:
# an undefined decision reads as "the engine is broken" and fails closed.
resource := object.get(input, "resource", {})

# A refusal says why: a deny, or no rule that allows.
default reason := null

reason := sprintf("denied by %s", [concat(", ", deny_layers)]) if count(deny_layers) > 0

reason := sprintf("no rule allows %v on %v", [
	object.get(input, "action", "this action"),
	object.get(resource, "type", "this resource"),
]) if {
	count(deny_layers) == 0
	count(allow_layers) == 0
}

# Fields the rules read that this request did not send: a deny rule on a
# field the application never sends silently never fires. The library logs
# them (solis/contract/data.json lists the fields).
default declared_resource_fields := []

declared_resource_fields := data.solis.contract.resource_fields

absent_fields := {field |
	some field in declared_resource_fields
	not field in object.keys(resource)
}

decision := {
	"allow": allow,
	"reason": reason,
	"deny_layers": deny_layers,
	"allow_layers": allow_layers,
	"absent_fields": absent_fields,
}
