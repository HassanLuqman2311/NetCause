from core.groundtruth import evaluate, truth_pairs
from tools.label_coverage import annotation_rows


def test_annotation_context_needs_same_second_domain_process_and_label():
    prefix = "Jan 21 00:00:09 dnsmasq[3468]: "
    lines = [prefix+msg for msg in ["query[A] x from a","forwarded x to b","reply x is c"]]
    tags = {1:{"a"},2:{"a","b"},3:{"a"}}
    assert list(annotation_rows(lines, tags.copy(), {1:9}, True)) == [
        (1,"exact",9), (2,"dns_context",9), (3,"dns_context",9)]
    for a, b in [(" x "," y "),("3468","321"),("09 ","10 ")]:
        bad = [lines[0], lines[1].replace(a,b), lines[2]]
        assert list(annotation_rows(bad, tags.copy(), {1:9}, True))[-1] == (3,"raw_only",None)
    assert list(annotation_rows(lines, tags | {2:{"other"}}, {1:9}, True))[1][1]=="raw_only"


def test_partial_labels_and_overlapping_successors():
    events = [dict(id=i, source_type=src, ts=i//2) for i,src in enumerate("abbcc",1)]
    labels = {1:{"a","b"},2:{"b"},3:{"a"},4:{"x"}}
    truth = truth_pairs(events, labels, 10)
    assert truth == {(1,2)}
    rows = [dict(a_id=1,b_id=j,category="weak") for j in range(2,6)]
    m = evaluate(rows, labels, truth)
    assert (m["both_labelled"],m["unverified"],m["disagreements"]) == (3,1,1)
    assert m["label_agreement"] == 2/3 and m["exact_link_fraction"] == 1/4
    assert evaluate(rows, {}, set())["label_agreement"] is None
