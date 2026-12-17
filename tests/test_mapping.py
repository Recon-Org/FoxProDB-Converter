import unittest

from etl.transform.mapping import specification


class MappingTests(unittest.TestCase):
    def rule(self, kind, **stats):
        field = dict(type=kind, length=19, decimal_precision=2, parsed=1, binary=False,
                     minimum=None, maximum=None, table='test', name='value')
        return specification(field, stats, 'cp1252')

    def test_numeric_capacity(self):
        self.assertEqual(self.rule('N', integer_digits=16, max_scale=2)['target_type'], 'numeric(18,2)')
        for stats in (dict(max_scale=3), dict(integer_digits=17)):
            self.assertEqual(self.rule('N', **stats)['target_type'], 'numeric')

    def test_bytes_and_blanks(self):
        self.assertEqual(self.rule('C', nul_text=1)['target_type'], 'bytea')
        self.assertEqual(self.rule('M', binary=1)['target_type'], 'bytea')
        self.assertEqual(self.rule('C', non_ascii=1)['review'], 'Confirm code page')
        self.assertEqual(self.rule('L', unspecified=1)['target_type'], 'boolean')
        with self.assertRaises(ValueError):
            self.rule('L')

    def test_unsupported_type(self):
        with self.assertRaises(ValueError):
            self.rule('X')
