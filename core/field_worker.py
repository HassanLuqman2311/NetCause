"""Read-only coverage scans for large, unprepared cases."""
from contextlib import closing
import sys

import orjson

from core.field_index import _MAX_BYTES, _Profile, _scan
from database.health import read_only


def scan(path, inv, files):
    result = {}
    size = 0
    with closing(read_only(path)) as conn:
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.create_aggregate("netcause_profile", 3, _Profile)
        for fid, parsed in files:
            raw = _scan(conn, inv, fid, parsed)
            if raw is None:
                return
            size += len(raw)
            if size > _MAX_BYTES:
                return
            result[str(fid)] = raw.decode()
    return result


if __name__ == "__main__":
    sys.stdout.buffer.write(orjson.dumps(scan(*orjson.loads(sys.stdin.buffer.read()))))
