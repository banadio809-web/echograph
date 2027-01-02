"""Item 4: class registry single-source + fingerprint_v2."""
from __future__ import annotations
import unittest
from cog3_graph.duckdb_store import candidate_fingerprint, candidate_fingerprint_v2
from policies.class_registry import ELIGIBILITY_ALIASES, canonical_class, cog4_class, cog5_class, eligibility_aliases

class ClassRegistryTest(unittest.TestCase):
    def test_canonical_via_scope_table(self):
        self.assertEqual(canonical_class('sql_injection'), 'sqli')
        self.assertEqual(canonical_class('Reflected XSS'), 'reflected_xss')
        self.assertEqual(canonical_class('arbitrary_file_upload'), 'arbitrary_file_upload')
    def test_cog4_reverse_lookup(self):
        self.assertEqual(cog4_class('sqli'), 'sql_injection')
        self.assertEqual(cog4_class('file_delete'), 'arbitrary_file_deletion')
        self.assertEqual(cog5_class('sqli'), 'sql_injection')
    def test_aliases_include_scope_keys(self):
        a = eligibility_aliases('sql_injection')
        self.assertIn('sqli', a)
        self.assertIn('sql_injection', a)
    def test_builtin_reexport_identical(self):
        from cog4_gates.engines.builtin_scanner import ELIGIBILITY_ALIASES as B
        self.assertIs(B, ELIGIBILITY_ALIASES)

class FingerprintV2Test(unittest.TestCase):
    def test_v2_domain_separated_and_normalized(self):
        a = candidate_fingerprint_v2('Demo', 'sql_injection', 'AJAX', 'Save', 'sql', '$wpdb->query')
        b = candidate_fingerprint_v2('demo', 'sqli', 'ajax', 'save', 'sql', '$wpdb->query()')
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)
        v1 = candidate_fingerprint('demo','sql_injection','ajax','save','sql','$wpdb->query')
        self.assertNotEqual(a, v1)
    def test_v2_class_spelling_irrelevant(self):
        a = candidate_fingerprint_v2('demo','sql_injection','ajax','save','sql','$wpdb->query')
        b = candidate_fingerprint_v2('demo','sqli','ajax','save','sql','$wpdb->query')
        self.assertEqual(a, b)

if __name__=='__main__':
    unittest.main()
