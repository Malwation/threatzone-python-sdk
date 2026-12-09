"""Recipe 14: Let the server pick the sandbox environment of a file.

Runnable two ways:

1. Against a live Threat.Zone instance:
       export PUBLIC_API_TOKEN="<your-api-token>"
       export PUBLIC_API_BASE_URL="https://app.threat.zone/public-api"  # optional
       python examples/recipe_14_auto_select_environment.py <file>

2. Imported by tests/integration/test_examples.py, which runs main() against
   FakeThreatZoneAPI.

The server routes each file to Windows, Linux, macOS or Android by its detected type.
Pass auto_select_environment=False to always start from the default OS of the plan.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from threatzone import ThreatZone
from threatzone.types import SubmissionCreated


def main(client: ThreatZone, sample: Path) -> SubmissionCreated:
    """Submit a file without naming an environment."""
    created = client.create_sandbox_submission(sample, auto_select_environment=True)
    print(f"Created submission {created.uuid}")
    if created.dynamic_skipped is not None:
        print(f"No sandbox for this file. It needs platform: {created.dynamic_skipped.platform}")
    return created


if __name__ == "__main__":
    api_key = os.environ.get("PUBLIC_API_TOKEN")
    if not api_key:
        raise SystemExit("PUBLIC_API_TOKEN env var is required to run this example live.")
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python examples/recipe_14_auto_select_environment.py <file>")

    base_url = os.environ.get("PUBLIC_API_BASE_URL", "https://app.threat.zone/public-api")

    client = ThreatZone(api_key=api_key, base_url=base_url)
    try:
        main(client, Path(sys.argv[1]))
    finally:
        client.close()
