import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from etl.transform.design import column, load_names, target_type


class DesignTests(unittest.TestCase):
    def test_untrusted_type(self):
        f = dict(source_type='N', width=19, scale=2, source_field='AMT', target_type='numeric(18,2)')
        self.assertEqual(target_type(f), 'numeric(18,2)')
        with self.assertRaises(ValueError):
            target_type(dict(f, target_type='double precision'))

    def test_nul_memo(self):
        f = dict(source_type='M', source_field='SETTINGS', nul_text=17, target_type='bytea')
        self.assertEqual(target_type(f), 'bytea')

    def test_names(self):
        self.assertEqual(column('CUST_NO', {}), 'cust_no')
        self.assertEqual(column('CUST_NO', {'CUST_NO': 'customer_number'}), 'customer_number')
        self.assertEqual(column('XMIN', {}), 'legacy_xmin')
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'names.json'
            for bad in ({'tables': {'a': 'x; DROP TABLE y'}}, {'columns': {'A': 'row_id'}}, {'other': {}}):
                path.write_text(json.dumps(bad))
                with self.assertRaises(ValueError):
                    load_names(Path(temp))
