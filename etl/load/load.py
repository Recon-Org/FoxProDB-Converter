import argparse
from collections import Counter
import gzip
from itertools import islice
import json
import os
from pathlib import Path
import time
from uuid import uuid4

import psycopg

from etl.common.files import digest
from etl.common.sql import identifier
from etl.load.database import batch, initialize
from etl.transform.design import design


def prepare(root, cfg):
    p = root / 'phase4'
    if digest(p/'package.json') != cfg['package_sha256'] or digest(root/'phase7/proposal.sql') != cfg['proposal_sha256']:
        raise ValueError('package pin')
    pkg = json.loads((p/'package.json').read_bytes())
    for file in ('load.sql.gz', 'validate.sql', 'schema.sql', 'mapping.csv'):
        if digest(p/file) != pkg['sha256'][file]:
            raise ValueError('artifact hash')
    spec, sql, _ = design(root)
    if sql.strip() != (root/'phase7/proposal.sql').read_text(encoding='utf8').strip():
        raise ValueError('design mismatch')
    if json.loads(json.dumps(spec)) != json.loads((root/'phase7/design.json').read_bytes()):
        raise ValueError('mapping mismatch')
    manifest = json.loads((root/'phase3/manifest.json').read_bytes())
    encodings = {t['source_file']: t['encoding'] for t in manifest['tables']}
    for column in spec['columns']:
        column['encoding'] = encodings[column['source_file']]
    _, begin, body = sql.partition('\nBEGIN;\n')
    if not begin or not body.endswith('\nCOMMIT;'):
        raise ValueError('unexpected transaction wrapper')
    return spec, (p/'schema.sql').read_text(encoding='utf8'), body.removesuffix('\nCOMMIT;')
