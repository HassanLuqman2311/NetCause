from ipaddress import ip_address
import pytest

from core.confirmed_dns import confirmed_names
from core.dns_sessions import verify_group

CLIENT = "192.0.2.5"
NAME = "app.example.org"


def test_incomplete_group_requires_independent_transactions():
    ptr = ip_address(CLIENT).reverse_pointer
    questions = [(ptr,"PTR"), (NAME,"A"), (NAME,"AAAA")]*2
    responses = [(CLIENT,NAME),(NAME,CLIENT)]*2 + [(NAME,"NODATA-IPv6")]
    assert not confirmed_names(CLIENT, questions, responses)
    def verify(name, family, count):
        return (name, family, count) == (NAME, "AAAA", 2)
    assert confirmed_names(CLIENT, questions, responses, verify) == {NAME, ptr}
    assert not confirmed_names(CLIENT, questions, responses[1:], verify)
    assert not confirmed_names(CLIENT, questions, responses + [(NAME, "192.0.2.7")], verify)


@pytest.mark.parametrize("conflict", [None,"port","transaction","duplicate","authority","positive","late","wrong","error"])
def test_exchange_requires_unique_matching_replies(conflict):
    rows, queries = [], []
    for i, family in enumerate(("A", "AAAA", "A", "AAAA")):
        port = 1500+i
        query = (0, 2*i, "eve_dns_query", NAME, "192.0.2.2", "192.0.2.53",
                 dict(proto="UDP", src_port=port, dest_port=53, transaction=i, qtype=family))
        queries.append(query)
        a = dict(proto="UDP", src_port=53, dest_port=port, transaction=i, code="NOERROR",
                 qtype="SOA" if family=="AAAA" else "A", addresses=[] if family=="AAAA" else [CLIENT])
        if i == 3:
            if conflict=="port":
                a["dest_port"] = 7800
            elif conflict=="transaction":
                a["transaction"] = 42
            elif conflict=="duplicate":
                rows.append(query)
            elif conflict=="positive":
                a["addresses"] = ["2001:db8::1"]
            elif conflict=="error":
                a["code"] = "SERVFAIL"
        if conflict == "wrong" and i == 0:
            a["addresses"] = ["192.0.2.99"]
        name = NAME if family=="A" else ("bad.example" if conflict=="authority" else "example.org")
        rows.extend([query, (1001 if conflict=="late" else 50, 2*i+1, "eve_dns_answer", name,
                             "192.0.2.53", "192.0.2.2", a)])
    assert bool(verify_group(rows, queries, "AAAA", 2, CLIENT)) == (conflict is None)
