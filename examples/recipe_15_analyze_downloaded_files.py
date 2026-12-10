"""Recipe 15: Analyse the files that a URL downloaded.

Runnable two ways:

1. Against a live Threat.Zone instance:
       export PUBLIC_API_TOKEN="<your-api-token>"
       export PUBLIC_API_BASE_URL="https://app.threat.zone/public-api"  # optional
       python examples/recipe_15_analyze_downloaded_files.py <url>

2. Imported by tests/integration/test_examples.py, which runs main() against
   FakeThreatZoneAPI.

Each completed download of the URL report has an artifact ID. The script sends every
file that the sandbox can run to a new sandbox submission.
"""

from __future__ import annotations

import os
import sys

from threatzone import ArtifactNotAnalyzableError, ThreatZone


def main(client: ThreatZone, url: str) -> list[str]:
    """Submit a URL and send each stored download to the sandbox. Return the new UUIDs."""
    created = client.create_url_submission(url, private=True)
    client.wait_for_completion(created.uuid, timeout=600)
    report = client.get_url_analysis(created.uuid)

    children: list[str] = []
    for item in report.downloaded_files:
        if item.state != "completed" or item.artifact_id is None:
            print(f"{item.filename}: {item.state} ({item.limit_reason or item.received_bytes})")
            continue
        try:
            child = client.analyze_artifact(
                created.uuid, item.artifact_id, auto_select_environment=True
            )
        except ArtifactNotAnalyzableError as exc:
            print(f"{item.filename}: the sandbox does not run type {exc.artifact_type}")
            continue
        print(f"{item.filename} ({item.detected_type}) -> {child.uuid}")
        children.append(child.uuid)
    return children


if __name__ == "__main__":
    api_key = os.environ.get("PUBLIC_API_TOKEN")
    if not api_key:
        raise SystemExit("PUBLIC_API_TOKEN env var is required to run this example live.")
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python examples/recipe_15_analyze_downloaded_files.py <url>")

    base_url = os.environ.get("PUBLIC_API_BASE_URL", "https://app.threat.zone/public-api")

    client = ThreatZone(api_key=api_key, base_url=base_url)
    try:
        main(client, sys.argv[1])
    finally:
        client.close()
