"""Recipe 13: Keep the submitted filename with dynamic_mimetype_check.

Runnable two ways:

1. Against a live Threat.Zone instance:
       export PUBLIC_API_TOKEN="<your-api-token>"
       export PUBLIC_API_BASE_URL="https://app.threat.zone/public-api"  # optional
       python examples/recipe_13_dynamic_mimetype_check.py <file>

2. Imported by tests/integration/test_examples.py, which runs main() against
   FakeThreatZoneAPI.

By default the server appends the detected real extension to the stored filename.
This script turns that off and reads the result back.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from threatzone import ThreatZone
from threatzone.types import Submission


def main(client: ThreatZone, sample: Path) -> Submission:
    """Submit a file with the filename kept as sent, then read the stored name."""
    sandbox = client.create_sandbox_submission(
        sample,
        private=True,
        metafields={"dynamic_mimetype_check": False, "timeout": 120},
    )
    print(f"Sandbox submission {sandbox.uuid} keeps the filename as sent.")

    static = client.create_static_submission(sample, private=True, dynamic_mimetype_check=False)
    detail = client.get_submission(static.uuid)
    if detail.file is not None:
        print(f"Stored name: {detail.file.name}")
        print(f"Canonicalisation ran: {detail.file.is_mimetype_checked}")
    return detail


if __name__ == "__main__":
    api_key = os.environ.get("PUBLIC_API_TOKEN")
    if not api_key:
        raise SystemExit("PUBLIC_API_TOKEN env var is required to run this example live.")
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python examples/recipe_13_dynamic_mimetype_check.py <file>")

    base_url = os.environ.get("PUBLIC_API_BASE_URL", "https://app.threat.zone/public-api")

    client = ThreatZone(api_key=api_key, base_url=base_url)
    try:
        main(client, Path(sys.argv[1]))
    finally:
        client.close()
