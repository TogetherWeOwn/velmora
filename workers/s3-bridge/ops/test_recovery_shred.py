import unittest

from recovery_shred import ShredError, Store, apply, identity


def version(name, version_id=None, *, current=True, marker=False):
    return {
        "name": name, "version_id": version_id, "current": current, "marker": marker,
        "etag": None if marker else '"etag"', "size": None if marker else 30,
    }


class FixtureStore:
    def __init__(self, rows):
        self.rows = {identity(row): row.copy() for row in rows}
        self.deleted = []

    def inventory(self):
        return list(self.rows.values())

    def delete(self, row):
        self.deleted.append(identity(row))
        del self.rows[identity(row)]


class TestShred(unittest.TestCase):
    def test_exact_historical_deletes_preserve_current_tombstones_and_allow_retry(self):
        control = version("m/g_keep")
        source = version("m/g_source")
        source_tombstone = version("m/del/g_tombstone")
        primary = FixtureStore([control, source, source_tombstone])
        offsite_versions = [
            version("m/g_source", "1", current=False),
            version("m/g_source", "2", current=False),
            version("m/g_source", "marker", marker=True),
            version("m/g_keep", "keep"),
            version("m/del/g_tombstone", "tombstone"),
        ]
        offsite = FixtureStore(offsite_versions)
        proof = [
            {"inventory": [control, source, source_tombstone], "delete": [1]},
            {"inventory": offsite_versions, "delete": [0, 1, 2]},
        ]

        # A previous attempt removed the first store and one old version.
        primary.delete(source)
        offsite.delete(offsite_versions[0])
        apply([primary, offsite], proof)
        apply([primary, offsite], proof)

        self.assertEqual(primary.deleted, [("m/g_source", "")])
        self.assertEqual(offsite.deleted, [
            ("m/g_source", "1"), ("m/g_source", "2"), ("m/g_source", "marker"),
        ])
        self.assertEqual(primary.inventory(), [control, source_tombstone])
        self.assertEqual(offsite.inventory(), offsite_versions[3:])

    def test_offsite_drift_refuses_before_mutating_either_store(self):
        source = version("m/g_source")
        copy = version("m/g_copy", "old")
        primary = FixtureStore([source])
        offsite = FixtureStore([copy, version("m/g_surprise", "new")])
        with self.assertRaises(ShredError):
            apply([primary, offsite], [
                {"inventory": [source], "delete": [0]},
                {"inventory": [copy], "delete": [0]},
            ])
        self.assertEqual(primary.deleted, [])
        self.assertEqual(offsite.deleted, [])

    def test_s3_delete_uses_the_primary_validator_and_exact_offsite_version(self):
        class FakeClient:
            def __init__(self):
                self.deletes = []

            def delete_object(self, **args):
                self.deletes.append(args)

        client = FakeClient()
        Store(client, "primary", "", False).delete(version("m/g_source"))
        Store(client, "replica", "data/", True).delete(version("m/g_source", "old"))
        self.assertEqual(client.deletes, [
            {"Bucket": "primary", "Key": "m/g_source", "IfMatch": '"etag"'},
            {"Bucket": "replica", "Key": "data/m/g_source", "VersionId": "old"},
        ])


if __name__ == "__main__":
    unittest.main()
