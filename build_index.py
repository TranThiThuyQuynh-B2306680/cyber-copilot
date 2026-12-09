from pathlib import Path

import chromadb
import yaml


ROOT = Path(__file__).resolve().parent
KNOWLEDGE_DIR = ROOT / "knowledge_base"
CHROMA_DIR = ROOT / "chroma_db"
COLLECTION_NAME = "security_knowledge"


def read_chunks(path):
    """Read one playbook and yield its sections with their metadata."""
    text = path.read_text(encoding="utf-8-sig")

    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        raise ValueError(f"Missing YAML metadata in {path.name}")

    header, body = text[4:].split("\n---\n", 1)
    metadata = yaml.safe_load(header)

    if not isinstance(metadata, dict) or not metadata.get("topic"):
        raise ValueError(f"Invalid playbook metadata in {path.name}")

    headings = {}
    lines = []
    in_code = False

    def make_chunk():
        section = " / ".join(headings.values())
        return {
            "id": f"{path.name}::{section}",
            "text": section + "\n\n" + "\n".join(lines).strip(),
            "metadata": {
                **metadata,
                "source_file": path.name,
                "section": section,
            },
        }

    for line in body.splitlines():
        if line.startswith("```"):
            in_code = not in_code

        level = len(line) - len(line.lstrip("#"))
        is_heading = (
            not in_code
            and 1 <= level <= 4
            and line[level:].startswith(" ")
        )

        if is_heading:
            if any(part.strip() for part in lines):
                yield make_chunk()

            # Keep parent headings and replace the current heading.
            headings = {
                n: title for n, title in headings.items() if n < level
            }
            headings[level] = line[level:].strip()
            lines = []
        else:
            lines.append(line)

    if in_code:
        raise ValueError(f"Unclosed code block in {path.name}")

    if any(part.strip() for part in lines):
        yield make_chunk()


def build_index():
    chunks = []

    for path in sorted(KNOWLEDGE_DIR.glob("*.md")):
        file_chunks = list(read_chunks(path))
        if not file_chunks:
            raise ValueError(f"No content found in {path.name}")
        chunks.extend(file_chunks)
        print(f"{path.name}: {len(file_chunks)} chunks")

    if not chunks:
        raise ValueError(f"No playbooks found in {KNOWLEDGE_DIR}")

    ids = [chunk["id"] for chunk in chunks]
    current_ids = set(ids)
    if len(current_ids) != len(ids):
        raise ValueError("Duplicate section headings found in a playbook")

    client = chromadb.PersistentClient(path=str(CHROMA_DIR))
    collection = client.get_or_create_collection(name=COLLECTION_NAME)

    collection.upsert(
        ids=ids,
        documents=[chunk["text"] for chunk in chunks],
        metadatas=[chunk["metadata"] for chunk in chunks],
    )

    # This collection is dedicated to the Markdown playbooks in knowledge_base.
    # Remove outdated chunks after the new content has been saved successfully.
    stored_ids = collection.get(include=[])["ids"]
    outdated_ids = [chunk_id for chunk_id in stored_ids if chunk_id not in current_ids]
    if outdated_ids:
        collection.delete(ids=outdated_ids)

    print(f"Total indexed chunks: {collection.count()}")


if __name__ == "__main__":
    build_index()