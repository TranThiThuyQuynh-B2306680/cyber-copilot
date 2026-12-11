
import json
from pathlib import Path
from functools import lru_cache

ROOT = Path(__file__).resolve().parent
MAPPING_PATH = ROOT / "data" / "signature_mapping.json"


@lru_cache(maxsize=1)
def load_signature_mapping():
    with MAPPING_PATH.open(encoding="utf-8-sig") as file:
        return json.load(file)


def resolve_signature(signature):
    mapping = load_signature_mapping()
    return mapping.get(signature, signature)


if __name__ == "__main__":
    from parser import load_alerts

    alerts = load_alerts(ROOT / "data" / "eve_real.json")

    mapped_count = 0

    for alert in alerts:
        original = alert["signature"]
        resolved = resolve_signature(original)

        if original != resolved:
            print(f"{original} -> {resolved}")
            mapped_count += 1

    print("\nTotal alerts:", len(alerts))
    print("Mapped alerts:", mapped_count)
    print("Unmapped alerts:", len(alerts) - mapped_count)
