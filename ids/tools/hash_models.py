"""Print SHA-256 digests for the model artifacts.

Copy the output into ids/config.py MODEL_SHA256 to enable load-time verification:

    python -m ids.tools.hash_models
"""

from __future__ import annotations

import json
import sys

from ..config import MODEL_FILES
from ..model_integrity import sha256_file


def main() -> int:
    digests = {}
    for name, path in MODEL_FILES.items():
        if not path.exists():
            print(f"missing: {path}", file=sys.stderr)
            continue
        digests[name] = sha256_file(path)
        print(f"{name:8s} {digests[name]}  {path}")
    print("\nMODEL_SHA256 = " + json.dumps(digests, indent=4))
    return 0


if __name__ == "__main__":
    sys.exit(main())
