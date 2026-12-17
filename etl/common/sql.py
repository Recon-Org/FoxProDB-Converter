TYPES = {'C': 'bytea', 'N': 'numeric', 'F': 'numeric', 'Y': 'numeric', 'D': 'date',
         'I': 'integer', 'L': 'boolean', 'T': 'timestamp without time zone',
         'M': 'jsonb', 'G': 'jsonb', 'P': 'jsonb', 'W': 'jsonb',
         'V': 'bytea', 'Q': 'bytea', '0': 'bytea', 'B': 'double precision'}


def identifier(name):
    if not name or '\0' in name or len(name.encode('utf-8')) > 63:
        raise ValueError(f'Unsupported PostgreSQL identifier: {name!r}')
    return '"' + name.replace('"', '""') + '"'


def literal(value):
    if '\0' in value:
        raise ValueError('NUL in SQL metadata')
    return "'" + value.replace("'", "''") + "'"
