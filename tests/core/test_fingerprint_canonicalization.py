import pathlib
import unittest

from cog3_graph.indexer import Cog3Indexer

def make_indexer():
    indexer = object.__new__(Cog3Indexer)
    indexer._php_bin = None
    indexer._use_bridge = False
    indexer.eligibility_path = pathlib.Path("does-not-exist-eligibility.json")
    return indexer

class FingerprintCanonicalizationTests(unittest.TestCase):
    def test_hash_paths_relative_vs_absolute(self):
        relative = pathlib.Path("cog3_graph/indexer.py")
        self.assertEqual(
            Cog3Indexer._hash_paths([relative]),
            Cog3Indexer._hash_paths([relative.resolve()]),
        )

    def test_hash_paths_order_invariant(self):
        paths = [
            pathlib.Path("cog3_graph/indexer.py"),
            pathlib.Path("pyproject.toml"),
        ]
        self.assertEqual(
            Cog3Indexer._hash_paths(paths),
            Cog3Indexer._hash_paths(list(reversed(paths))),
        )

    def test_components_drop_eligibility_file_hash(self):
        components = make_indexer()._cache_fingerprint_components(
            {"eligible_classes": ["Foo"], "role_mask": {}},
            {"slug": "fixture"},
        )
        self.assertNotIn("eligibility_file_sha256", components)
        self.assertIn("eligibility_roles_sha256", components)

    def test_roles_hash_invariant_to_order_and_backslashes(self):
        indexer = make_indexer()
        first = indexer._cache_fingerprint_components(
            {
                "eligible_classes": ["\\Foo\\Bar", "Baz"],
                "role_mask": {"\\Foo\\Bar": "admin"},
            },
            {"slug": "fixture"},
        )
        second = indexer._cache_fingerprint_components(
            {
                "eligible_classes": ["Baz", "Foo\\Bar", "Foo\\Bar"],
                "role_mask": {"Foo\\Bar": "admin"},
            },
            {"slug": "fixture"},
        )
        self.assertEqual(first, second)

    def test_eligibility_metadata_does_not_bust_components(self):
        indexer = make_indexer()
        base = {
            "eligible_classes": ["Foo"],
            "role_mask": {},
            "decision": "eligible",
            "reasons": ["installs above threshold"],
            "mvdp_status": "enrolled",
            "policy_version": "1",
        }
        changed = dict(
            base,
            reasons=["reworded reason"],
            mvdp_status="unknown",
            policy_version="2",
        )
        self.assertEqual(
            indexer._cache_fingerprint_components(base, {"slug": "fixture"}),
            indexer._cache_fingerprint_components(changed, {"slug": "fixture"}),
        )

    def test_roles_hash_changes_with_role(self):
        indexer = make_indexer()
        admin = indexer._cache_fingerprint_components(
            {"eligible_classes": ["Foo"], "role_mask": {"Foo": "admin"}},
            {"slug": "fixture"},
        )
        subscriber = indexer._cache_fingerprint_components(
            {"eligible_classes": ["Foo"], "role_mask": {"Foo": "subscriber"}},
            {"slug": "fixture"},
        )
        self.assertNotEqual(
            admin["eligibility_roles_sha256"],
            subscriber["eligibility_roles_sha256"],
        )

if __name__ == "__main__":
    unittest.main()
