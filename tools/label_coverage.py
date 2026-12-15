"""Account for AIT line annotations independently of correlation. No evidence writes."""
import argparse
import json
import re
from collections import Counter
from contextlib import closing
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from core.integrity import sha256_file
from database.health import read_only
from tools.attack_scope import gather_key


DNS = re.compile(r"^(.+?dnsmasq\[\d+\]: )(\S+) (\S+) ")


def annotation_rows(raw, annotations, events, dns=False):
    """Keep exact labels separate from corroborating lines in a contiguous DNS exchange."""
    pending = None
    for line, text in enumerate(raw, 1):
        tags = annotations.pop(line, None)
        event = events.get(line)
        anchor = None
        if dns:
            m = DNS.match(text)
            if m and event and tags and m[2].startswith("query["):
                pending = (m[1], m[3], event, tags, "forwarded")
            elif (m and pending and tags and m[1] == pending[0] and m[3] == pending[1]
                  and m[2] == pending[4] and not tags.isdisjoint(pending[3])):
                anchor = pending[2]
                pending = (*pending[:4], "reply") if m[2] == "forwarded" else None
            else:
                pending = None
        if tags:
            status = "exact" if event else "dns_context" if anchor else "raw_only"
            yield line, status, event or anchor


def coverage(conn, inv, root, output=None):
    files = {}
    for fid, path, digest in conn.execute(
            "SELECT id,path,sha256 FROM evidence_files WHERE investigation_id=?", (inv,)):
        key = gather_key(path)
        if key:
            if key in files:
                raise ValueError("Ambiguous evidence path: " + key)
            files[key] = fid, digest
    root = root.resolve()
    results = {}
    totals = Counter()
    for path in sorted((root/"labels").rglob("*")):
        if not path.is_file():
            continue
        key = path.relative_to(root/"labels").as_posix()
        raw = (root/"gather"/key).resolve()
        if not raw.is_relative_to(root/"gather"):
            raise ValueError("Evidence outside dataset")
        counts = Counter()
        annotations = {}
        with path.open(encoding="utf-8-sig") as src:
            for row in src:
                entry = json.loads(row)
                if entry.get("labels"):
                    annotations.setdefault(int(entry["line"]), set()).update(entry["labels"])
        if key not in files:
            counts["not_imported"] = len(annotations)
        elif not raw.is_file() or sha256_file(raw) != files[key][1]:
            counts["unverified_file"] = len(annotations)
        else:
            events = dict(conn.execute("SELECT source_line,id FROM events WHERE evidence_file_id=? "
                                       "AND investigation_id=?", (files[key][0], inv)))
            with raw.open(encoding="utf-8", errors="replace") as src:
                for line, status, eid in annotation_rows(src, annotations, events, raw.name == "dnsmasq.log"):
                    counts[status] += 1
                    if output is not None and status == "dns_context":
                        print(json.dumps(dict(path=key, line=line, query_event_id=eid)), file=output)
            counts["out_of_range"] = len(annotations)
        results[key] = dict(counts)
        totals.update(counts)
    if not results:
        raise ValueError("No label files in dataset")
    return {"files": results, "totals": dict(totals), "lines": sum(totals.values())}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--db", default=DEFAULT_DB_PATH)
    parser.add_argument("--investigation", required=True)
    parser.add_argument("--context", type=Path, help="New JSONL file for corroborating DNS line references")
    args = parser.parse_args()
    with closing(read_only(args.db)) as c:
        c.execute("BEGIN")
        case = c.execute("SELECT id FROM investigations WHERE name=?", (args.investigation,)).fetchone()
        if not case:
            parser.error("Unknown investigation")
        if args.context:
            with args.context.open("x", encoding="utf8") as f:
                report = coverage(c, case[0], args.root, f)
        else:
            report = coverage(c, case[0], args.root)
        print(json.dumps(report, indent=2))
