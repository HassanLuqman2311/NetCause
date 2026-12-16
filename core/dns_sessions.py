"""Relate DNS requests and responses within a single EVE file."""
from collections import defaultdict
from core.dns_context import _meta
from core.support import inventory


def exchange_key(row):
    ms, line, kind, name, src, dst, data = row
    sp, dp, tx = data.get("src_port"), data.get("dest_port"), data.get("transaction")
    if (data.get("proto") != "UDP" or not src or not dst or src == dst
            or type(tx) is not int or not 0 <= tx <= 65535
            or type(sp) is not int or type(dp) is not int):
        return
    if sp == 53 and kind == "eve_dns_answer":
        src, dst, sp, dp = dst, src, dp, sp
    if dp == 53 and 0 < sp <= 65535 and sp != 53:
        return src, dst, sp, tx


def exchanges(rows):
    """One query per directed socket and transaction, including authority rows."""
    queries, answers = {}, defaultdict(list)
    for row in rows:
        key = exchange_key(row)
        if key is None:
            continue
        if row[2] == "eve_dns_query":
            queries[key] = row if key not in queries else None
        elif row[2] == "eve_dns_answer":
            answers[key].append(row)
    for key, group in answers.items():
        query = queries.get(key)
        if not query or any(not (0 <= a[0]-query[0] <= 1000 and query[1] < a[1]) for a in group):
            continue
        yield query, group


def corroborate(ctx, stamp, observer, name, family, count, address, stop_ms):
    """Require full application and authority evidence for every query in a repeated group."""
    files = [f["file_id"] for f in inventory(ctx.conn, ctx.inv) if f["source_type"] == "suricata"]
    if not 1 <= len(files) <= 64:
        return
    proofs = []
    for fid in files:
        raw = ctx.conn.execute("""SELECT ms,line,kind,name,src,dst,detail FROM support_records
            WHERE file_id=? AND ms BETWEEN ? AND ? AND kind IN ('eve_dns_query','eve_dns_answer')
            AND (src=? OR dst=?) ORDER BY ms,line LIMIT 513""",
            (fid, stamp, min(stamp+999, stop_ms), observer, observer)).fetchall()
        if len(raw) > 512:
            return
        rows = [(*r[:-1], _meta(r[-1])) for r in raw]
        related = [q for q in rows if q[2] == "eve_dns_query" and q[3] == name and q[4] == observer]
        if not related:
            continue
        if len(related) != 2*count:
            return
        proof = verify_group(rows, related, family, count, address)
        if not proof:
            return
        proofs.append((fid, proof))
    if len(proofs) == 1:
        return proofs[0]


def verify_group(rows, related, family, count, address):
    """The missing family must have a successful authority response and no positive address."""
    verified = defaultdict(list)
    for query, answers in exchanges(rows):
        if query not in related:
            continue
        name, qtype = query[3], query[-1].get("qtype")
        if qtype not in ("A", "AAAA") or any(a[-1].get("code") != "NOERROR" for a in answers):
            return
        if qtype == family:
            if not all(a[-1].get("qtype") == "SOA" and not a[-1].get("addresses")
                       and a[3] and name.endswith("." + a[3]) for a in answers):
                return
        else:
            direct = [a for a in answers if a[-1].get("qtype") == qtype and a[3] == name]
            if len(direct) != 1 or direct[0][-1].get("addresses") != [address]:
                return
            if any(a not in direct and a[-1].get("qtype") != "NS" for a in answers):
                return
        verified[qtype].append((query[1], [a[1] for a in answers]))
    if len(verified["A"]) == len(verified["AAAA"]) == count:
        return verified["A"] + verified["AAAA"]
