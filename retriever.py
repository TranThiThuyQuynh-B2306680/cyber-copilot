import chromadb

from build_index import CHROMA_DIR, COLLECTION_NAME, ROOT
from parser import load_alerts
from signature_mapper import resolve_signature

def retrieve_context(alert, collection, top_k=3):
    """Rank playbook sections registered for the alert signature."""
    signature = alert["signature"]
    lookup_signature = resolve_signature(signature)
    category = alert.get("category") or ""
    query = f"{signature} {category}".strip()

    results = collection.query(
        query_texts=[query],
        n_results=top_k,
        where={"alert_signature": lookup_signature},
        include=["documents", "metadatas", "distances"],
    )

    matches = []
    for document, metadata, distance in zip(
        results["documents"][0],
        results["metadatas"][0],
        results["distances"][0],
    ):
        matches.append({
            "source_file": metadata["source_file"],
            "section": metadata["section"],
            "content": document,
            "distance": distance,
        })

    return matches


if __name__ == "__main__":
    client = chromadb.PersistentClient(path=str(CHROMA_DIR))
    collection = client.get_collection(name=COLLECTION_NAME)
    alerts = load_alerts(ROOT / "data" / "eve.json")

    print(f"Indexed chunks: {collection.count()}")
    print(f"Alerts to check: {len(alerts)}")

    for alert in alerts:
        print(f"\nAlert: {alert['signature']}")

        matches = retrieve_context(alert, collection)
        if not matches:
            print("  No matching playbook for this alert signature.")
        for rank, match in enumerate(matches, start=1):
            print(f"  {rank}. {match['source_file']}")
            print(f"     Section: {match['section']}")
            print(f"     Distance: {match['distance']:.4f}")
