import csv
import hashlib
import json
from mmap import ACCESS_READ, mmap


def write_csv(path, rows):
    keys = list(dict.fromkeys(k for row in rows for k in row)) or ['status']
    with path.open('w', newline='', encoding='utf-8') as stream:
        writer = csv.DictWriter(stream, fieldnames=keys)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: json.dumps(v, default=str) if isinstance(v, (dict, list)) else v
                             for k, v in row.items()})


def opened(stack, path):
    stream = stack.enter_context(path.open('rb'))
    return stack.enter_context(mmap(stream.fileno(), 0, access=ACCESS_READ))


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()
