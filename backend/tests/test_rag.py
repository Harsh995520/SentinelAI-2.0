from app.services.rag import ingest_knowledge_document, search_knowledge


def test_rag_ingest_and_grounded_retrieval(test_db):
    content = (
        "# Brute Force Containment Playbook\n\n"
        "When detecting repeated SSH failed logins from an external IP address, "
        "propose a temporary 24-hour firewall block rule and revoke active SSO sessions.\n\n"
        "## Recovery\n\n"
        "Rotate credentials and enable FIDO2 MFA for affected accounts."
    ).encode("utf-8")

    doc = ingest_knowledge_document(
        db=test_db,
        title="Brute Force Containment Playbook",
        filename="bf_playbook.md",
        content_bytes=content,
        category="playbook",
    )
    assert doc.chunk_count >= 1

    res = search_knowledge(test_db, query="SSH failed logins firewall block", top_k=3)
    assert res["total_chunks_indexed"] >= 1
    assert len(res["results"]) >= 1
    assert res["results"][0]["document_title"] == "Brute Force Containment Playbook"
    assert res["results"][0]["score"] > 0
