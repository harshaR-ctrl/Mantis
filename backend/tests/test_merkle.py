"""Phase 4: an RFC 6962-style Merkle log (SHA3-256) over the audit records, signed tree heads, inclusion and
consistency proofs, and an outside verifier that needs no database access."""
import json

import pytest

from mantis import client as cli
from mantis import merkle, verify_log
from mantis.models import CTX_TREE_HEAD


def _leaves(n):
    return [merkle.leaf_hash(f"record-{i}".encode()) for i in range(n)]


@pytest.mark.parametrize("n", list(range(1, 34)) + [64, 100])
def test_inclusion_proofs_verify_for_every_leaf(n):
    leaves = _leaves(n)
    root = merkle.root(leaves)
    for i in range(n):
        assert merkle.verify_inclusion(leaves[i], i, n, merkle.inclusion_proof(i, leaves), root)


@pytest.mark.parametrize("n", [1, 2, 3, 5, 7, 8, 9, 16, 17, 31, 33])
def test_consistency_proofs_verify_for_every_older_size(n):
    leaves = _leaves(n)
    for m in range(1, n + 1):
        proof = merkle.consistency_proof(m, leaves)
        assert merkle.verify_consistency(m, n, merkle.root(leaves[:m]), merkle.root(leaves), proof)


def test_a_changed_leaf_breaks_both_proofs():
    leaves = _leaves(13)
    root = merkle.root(leaves)
    forged = merkle.leaf_hash(b"forged")
    assert not merkle.verify_inclusion(forged, 4, 13, merkle.inclusion_proof(4, leaves), root)
    rewritten = leaves[:4] + [forged] + leaves[5:]
    old_root = merkle.root(leaves[:9])
    assert not merkle.verify_consistency(9, 13, old_root, merkle.root(rewritten), merkle.consistency_proof(9, rewritten))


def test_wrong_index_or_size_fails():
    leaves = _leaves(10)
    proof, root = merkle.inclusion_proof(3, leaves), merkle.root(leaves)
    assert not merkle.verify_inclusion(leaves[3], 4, 10, proof, root)
    assert not merkle.verify_inclusion(leaves[3], 10, 10, proof, root)
    # size and root always come together in a signed tree head; the same proof against another size's root fails
    assert not merkle.verify_inclusion(leaves[3], 3, 11, proof, merkle.root(leaves + _leaves(11)[10:]))


def test_gateway_signs_tree_heads_and_serves_proofs(client):
    head = client.get("/log/tree-head").json()
    assert head["tree_head"]["tree_size"] > 0 and head["tree_head"]["identity_key_sha3"] == head["identity_key_sha3"]
    assert verify_log.check_tree_head(head, pinned=head["identity_key_sha3"]).tree_size == head["tree_head"]["tree_size"]
    th = head["tree_head"]
    inc = client.get(f"/log/inclusion/1?tree_size={th['tree_size']}").json()
    assert verify_log.record_included(inc, th["root_hash"])
    assert client.get("/log/inclusion/0").status_code == 404
    assert client.get(f"/log/inclusion/1?tree_size={th['tree_size'] + 999}").status_code == 404


def test_tree_head_with_a_bad_signature_is_rejected(client):
    head = client.get("/log/tree-head").json()
    head["tree_head"]["root_hash"] = "0" * 64
    with pytest.raises(verify_log.LogError, match="signature"):
        verify_log.check_tree_head(head, pinned=head["identity_key_sha3"])
    assert CTX_TREE_HEAD == b"MANTIS/v1/tree-head"


def _http_check(client, saved):
    return verify_log.check(cli.HttpGateway(http=client), saved)


def test_outside_verifier_accepts_honest_growth(client, tmp_path):
    saved = verify_log.save(cli.HttpGateway(http=client), tmp_path / "head.json")
    client.post("/demo/world")  # more records
    report = _http_check(client, json.loads((tmp_path / "head.json").read_text()))
    assert report["ok"] and report["grew_from"] == saved["tree_head"]["tree_size"] and report["records_checked"] > 0


@pytest.mark.parametrize("rewrite", [False, True])
def test_outside_verifier_catches_an_edited_or_fully_rewritten_history(client, tmp_path, rewrite):
    saved = verify_log.save(cli.HttpGateway(http=client), tmp_path / "head.json")
    gw = client.app.state.gw
    cli.tamper_history(gw.db_path, seq=2, rewrite=rewrite)
    if rewrite:
        assert gw.verify_audit()["valid"]  # the hash chain itself was re-linked and looks intact...
    report = _http_check(client, saved)
    assert not report["ok"]  # ...but the signed tree head the verifier saved earlier exposes it
    assert report["problems"]
