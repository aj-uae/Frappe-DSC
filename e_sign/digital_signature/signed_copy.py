"""Pick which Signed request to serve when a document has several signed copies
(e.g. customer copy and warehouse copy from add-on DSC Rules)."""

import frappe


def pick_signed_request(doctype, name, print_format=None, fields=("name", "signed_file")):
	"""Return the Signed DSC Signing Request to serve, or None.

	Prefers the copy whose rule uses the requested print format. Otherwise the
	primary copy: the one from the rule with the lowest priority number
	(add-on copies have a higher number), then the oldest request.
	"""
	requests = frappe.get_all(
		"DSC Signing Request",
		filters={"source_doctype": doctype, "source_name": name, "status": "Signed"},
		fields=[*fields, "rule", "creation"],
		order_by="creation asc",
	)
	if not requests:
		return None

	rule_info = {}
	for r in requests:
		if r.rule and r.rule not in rule_info:
			rule_info[r.rule] = frappe.db.get_value(
				"DSC Rule", r.rule, ["print_format", "priority"], as_dict=True
			)

	if print_format:
		for r in requests:
			info = rule_info.get(r.rule)
			if info and info.print_format == print_format:
				return r

	def key(r):
		info = rule_info.get(r.rule)
		return (info.priority if info and info.priority is not None else 10**9, r.creation)

	return sorted(requests, key=key)[0]
