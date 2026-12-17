import json
from pathlib import PurePosixPath
import re
import struct

from dbfread import DBF


def read_at(stream, offset, length, size):
    if offset < 0 or offset + length > size:
        raise ValueError(f'read outside file: offset={offset}, length={length}, size={size}')
    stream.seek(offset)
    data = stream.read(length)
    if len(data) != length:
        raise ValueError(f'short read at offset={offset}')
    return data


def cdx_catalog(stream, size, root, key_length):
    seen, tags = set(), []
    pending = [(root, 0)]
    while pending:
        offset, depth = pending.pop()
        if depth > 64 or offset in seen or offset < 1024 or offset % 512:
            raise ValueError(f'invalid/cyclic directory page {offset}')
        seen.add(offset)
        page = read_at(stream, offset, 512, size)
        flags, count = struct.unpack_from('<HH', page)
        if flags & ~3:
            raise ValueError(f'unsupported directory node flags {flags}')
        if flags & 2:
            free = struct.unpack_from('<H', page, 12)[0]
            mask = struct.unpack_from('<I', page, 14)[0]
            record_bits, dup_bits, trail_bits, width = page[20:24]
            if not (1 <= width <= 8 and record_bits + dup_bits + trail_bits == width * 8 and
                    mask == (1 << record_bits) - 1 and
                    page[18] == (1 << dup_bits) - 1 and page[19] == (1 << trail_bits) - 1 and
                    24 + count * width <= 512):
                raise ValueError(f'unsupported compressed directory layout at {offset}')
            cursor, previous = 512, b''
            for i in range(count):
                packed = int.from_bytes(page[24 + i * width:24 + (i + 1) * width], 'little')
                tag_offset = packed & mask
                duplicate = (packed >> record_bits) & ((1 << dup_bits) - 1)
                trailing = (packed >> (width * 8 - trail_bits)) & ((1 << trail_bits) - 1)
                literal = key_length - duplicate - trailing
                if literal < 0 or duplicate > len(previous) or cursor - literal < 24 + count * width:
                    raise ValueError(f'invalid directory compression at {offset}')
                cursor -= literal
                key = previous[:duplicate] + page[cursor:cursor + literal] + b' ' * trailing
                name = key.rstrip(b' \0').decode('ascii', 'strict')
                if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]{0,9}', name):
                    raise ValueError(f'unsupported tag name at {offset}')
                tags.append((name, tag_offset))
                previous = key
            if cursor - (24 + count * width) != free:
                raise ValueError(f'directory free-space mismatch at {offset}')
        else:
            if 12 + count * (key_length + 8) > 512:
                raise ValueError(f'oversized directory branch {offset}')
            for i in reversed(range(count)):
                child = struct.unpack_from('>I', page, 12 + i * (key_length + 8) + key_length + 4)[0]
                pending.append((child, depth + 1))
    if len({name.casefold() for name, _ in tags}) != len(tags):
        raise ValueError('duplicate directory tag names')
    return tags, sorted(seen)


def cdx_headers(path, encoding='cp1252'):
    size = path.stat().st_size
    with path.open('rb') as stream:
        header = read_at(stream, 0, 1024, size)
        root = struct.unpack_from('<I', header)[0]
        key_length = struct.unpack_from('<H', header, 12)[0]
        if not header[14] & 64 or key_length != 10 or size % 512:
            raise ValueError('unsupported compound index layout')
        tags, pages = cdx_catalog(stream, size, root, key_length)
        result = []
        for name, offset in tags:
            if offset < 1024 or offset % 512:
                raise ValueError(f'invalid tag header pointer {offset}')
            raw = read_at(stream, offset, 1024, size)
            tag_root = struct.unpack_from('<I', raw)[0]
            if tag_root < 1024 or tag_root % 512 or tag_root + 512 > size:
                raise ValueError(f'invalid key-tree root for {name}')
            for_pos, for_len, key_pos, key_len = struct.unpack_from('<HHHH', raw, 504)
            def expression(pos, length):
                if length < 1 or pos + length > 512:
                    raise ValueError(f'unsupported expression bounds for {name}')
                data = raw[512 + pos:512 + pos + length]
                if data[-1:] != b'\0' or b'\0' in data[:-1]:
                    raise ValueError(f'invalid expression terminator for {name}')
                return data[:-1].decode(encoding, 'strict')
            order = struct.unpack_from('<H', raw, 502)[0]
            result.append(dict(index_file=path.name, tag=name, header_offset=offset, root_offset=tag_root,
                               key_length=struct.unpack_from('<H', raw, 12)[0], flags=raw[14], signature=raw[15],
                               expression=expression(key_pos, key_len), filter_expression=expression(for_pos, for_len),
                               unique_subset=bool(raw[14] & 1), has_filter_flag=bool(raw[14] & 8),
                               sort_order={0: 'ascending', 1: 'descending'}.get(order, 'UNVERIFIED'),
                               collation='UNVERIFIED', primary='UNVERIFIED', candidate='UNVERIFIED',
                               header_hex=raw.hex(), status='VERIFIED binary metadata; not native-engine certified'))
    return result, pages
