import runpy
import sys

STEPS = {'assess': 'etl.extract.assess', 'analyze': 'etl.extract.analyze', 'extract': 'etl.extract.snapshot',
         'raw': 'etl.transform.raw', 'mapping': 'etl.transform.mapping', 'quality': 'etl.validate.quality',
         'design': 'etl.transform.design', 'load': 'etl.load.load', 'reconcile': 'etl.validate.reconcile'}

if len(sys.argv) < 2 or sys.argv[1] not in STEPS:
    raise SystemExit(f"usage: python -m etl {{{','.join(STEPS)}}} [arguments]")
step = sys.argv.pop(1)
sys.argv[0] = f'etl {step}'
runpy.run_module(STEPS[step], run_name='__main__')
