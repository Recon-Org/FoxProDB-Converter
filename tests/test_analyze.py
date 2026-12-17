import io
from pathlib import Path
import struct
import tempfile
import unittest

from etl.common.metadata import cdx_headers, memo_payload, property_list
from etl.extract.relationships import application_evidence, profile_relationships
from tests.test_assess import fixture


def cdx_fixture(path, branch=False):
    leaf = 1536 if branch else 1024
    tag = leaf + 512
    root = tag + 1024
    data = bytearray(root + 512)
    struct.pack_into('<I', data, 0, 1024)
    struct.pack_into('<H', data, 12, 10)
    data[14] = 224
    if branch:
        struct.pack_into('<HHII', data, 1024, 1, 1, 0xFFFFFFFF, 0xFFFFFFFF)
        struct.pack_into('>I', data, 1024 + 12 + 10 + 4, leaf)
    struct.pack_into('<HHII', data, leaf, 3, 1, 0xFFFFFFFF, 0xFFFFFFFF)
    struct.pack_into('<H', data, leaf + 12, 483)
    struct.pack_into('<I', data, leaf + 14, 65535)
    data[leaf + 18:leaf + 24] = bytes([15, 15, 16, 4, 4, 3])
    data[leaf + 24:leaf + 27] = (tag | (8 << 20)).to_bytes(3, 'little')
    data[leaf + 510:leaf + 512] = b'ID'
    struct.pack_into('<I', data, tag, root)
    struct.pack_into('<H', data, tag + 12, 15)
    data[tag + 14] = 96
    struct.pack_into('<HHHH', data, tag + 504, 3, 1, 0, 3)
    data[tag + 512:tag + 516] = b'id\0\0'
    path.write_bytes(data)
    return data, leaf


class AnalyzeTests(unittest.TestCase):
    def test_source_relations_keep_alias_scope_and_never_execute(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'sample.prg').write_text('PROCEDURE a\nSELECT CHILD\nSET RELATION TO id INTO parent\n'
                                             'SET RELATION TO\nPROCEDURE b\nSET RELATION TO key INTO other\n'
                                             'SELECT (dynamic)\nSET RELATION TO id INTO parent\n'
                                             '* SET RELATION TO false INTO ignored\n', encoding='cp1252')
            result = application_evidence(root, ['child', 'parent'])
            hits = result['evidence']
            self.assertEqual(len(hits), 4)
            self.assertEqual(hits[0]['source_alias'], 'CHILD')
            self.assertEqual(hits[0]['relation_expression'], 'id')
            self.assertIn('relation_interpretation', hits[1])
            self.assertIsNone(hits[2]['source_alias'])
            self.assertEqual(hits[3]['source_alias'], 'DYNAMIC; unresolved')
            self.assertEqual(result['files'][0]['before'], result['files'][0]['after'])

    def test_shared_prefix_tag_compression(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'table.cdx'
            data, leaf = cdx_fixture(path)
            data.extend(bytes(1536))
            struct.pack_into('<H', data, leaf + 2, 2)
            struct.pack_into('<H', data, leaf + 12, 479)
            data[leaf + 27:leaf + 30] = (3072 | (2 << 16) | (7 << 20)).to_bytes(3, 'little')
            data[leaf + 509] = ord('2')
            data[3072:4096] = data[1536:2560]
            struct.pack_into('<I', data, 3072, 4096)
            path.write_bytes(data)
            tags, _ = cdx_headers(path)
            self.assertEqual([t['tag'] for t in tags], ['ID', 'ID2'])

    def test_directory_leaf_and_branch(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'table.cdx'
            for branch in (False, True):
                cdx_fixture(path, branch)
                tags, pages = cdx_headers(path)
                self.assertEqual(tags[0]['tag'], 'ID')
                self.assertEqual(tags[0]['expression'], 'id')
                self.assertEqual(tags[0]['filter_expression'], '')
                self.assertFalse(tags[0]['unique_subset'])
                self.assertEqual(len(pages), 2 if branch else 1)

    def test_invalid_compression_and_pointer_fail_explicitly(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'table.cdx'
            data, leaf = cdx_fixture(path)
            data[leaf + 12] = 0
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'free-space'):
                cdx_headers(path)
            data, leaf = cdx_fixture(path)
            data[leaf + 24:leaf + 27] = (65024 | (8 << 20)).to_bytes(3, 'little')
            path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'outside file'):
                cdx_headers(path)

    def test_property_framing_and_memo_bounds(self):
        raw = struct.pack('<IHB', 8, 1, 17) + b'\0'
        props = property_list(raw)
        self.assertEqual(props[0]['id'], 17)
        self.assertEqual(props[0]['value_hex'], '00')
        with self.assertRaises(ValueError):
            property_list(raw[:-1])
        with self.assertRaises(ValueError):
            property_list(struct.pack('<IH', 0, 1) + b'\0')
        with self.assertRaises(ValueError):
            memo_payload(io.BytesIO(bytes(512)), 2, 512, 512)

    def test_full_key_profiles_counts_duplicates_orphans_and_blanks(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source, output = base / 'source', base / 'out'
            output.mkdir()
            parent = fixture(source, 'parent')
            child = fixture(source, 'child')
            data = bytearray(child.read_bytes())
            header_length = struct.unpack_from('<H', data, 8)[0]
            data[header_length + 2 * 14 + 1:header_length + 2 * 14 + 5] = b'   9'
            child.write_bytes(data)
            assessment = dict(tables=[dict(path=p.name, header_length=header_length, record_length=14,
                                           counts=dict(physical=3)) for p in (parent, child)],
                              fields=[dict(table=p.name, name='ID', type='N', length=4, offset=1, nullable=False)
                                      for p in (parent, child)])
            plan = [dict(id='R1', parent_table='parent.DBF', parent_fields=['ID'],
                         child_table='child.DBF', child_fields=['ID'])]
            result = profile_relationships(source, assessment, plan, output)[0]
            self.assertEqual(result['matched_records'], 1)
            self.assertEqual(result['unmatched_nonblank_records'], 1)
            self.assertEqual(result['parent_profile']['deleted_records'], 1)
            self.assertTrue(result['parent_profile']['unique_nonblank'])
            self.assertFalse(list(output.iterdir()))
            data[header_length + 2 * 14 + 1:header_length + 2 * 14 + 5] = b'    '
            child.write_bytes(data)
            result = profile_relationships(source, assessment, plan, output)[0]
            self.assertEqual(result['child_profile']['blank_component_records'], 1)
            self.assertEqual(result['matched_records'], 1)
            self.assertEqual(result['unmatched_nonblank_records'], 0)
            data = bytearray(parent.read_bytes())
            data[header_length + 2 * 14 + 1:header_length + 2 * 14 + 5] = b'   1'
            parent.write_bytes(data)
            result = profile_relationships(source, assessment, plan, output)[0]
            self.assertEqual(result['parent_profile']['duplicate_key_values'], 1)
            self.assertEqual(result['ambiguous_parent_match_records'], 1)


if __name__ == '__main__':
    unittest.main()
