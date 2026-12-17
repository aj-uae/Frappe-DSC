# Copyright (c) 2026, Ragav and Contributors
# See license.txt

from unittest.mock import patch

import frappe
from frappe.tests.utils import FrappeTestCase

from e_sign.digital_signature import rule_engine


def _rule(name, priority, add_on=0):
	return frappe._dict(
		name=name,
		priority=priority,
		run_with_other_rules=add_on,
		company=None,
		trigger_workflow_state=None,
		signature_template=None,
	)


class TestDSCRule(FrappeTestCase):
	def _run(self, rules):
		created = []

		def fake_create(doc, rule):
			created.append(rule.name)
			return None  # no request name: skips audit events

		doc = frappe._dict(doctype="Delivery Note", name="DN-T-1", company=None)
		with (
			patch.object(rule_engine, "get_matching_rules", return_value=rules),
			patch.object(rule_engine, "evaluate_conditions", return_value=True),
			patch.object(rule_engine, "create_signing_request", side_effect=fake_create),
		):
			rule_engine._evaluate_rules(doc, "on_submit")
		return created

	def test_first_match_wins_without_flag(self):
		self.assertEqual(self._run([_rule("A", 10), _rule("B", 11)]), ["A"])

	def test_add_on_rule_also_signs(self):
		self.assertEqual(self._run([_rule("A", 10), _rule("B", 11, add_on=1)]), ["A", "B"])

	def test_plain_rule_after_add_on_still_skipped(self):
		rules = [_rule("A", 10), _rule("B", 11, add_on=1), _rule("C", 12)]
		self.assertEqual(self._run(rules), ["A", "B"])
