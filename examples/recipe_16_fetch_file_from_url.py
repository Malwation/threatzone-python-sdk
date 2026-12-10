"""Recipe 16: Let the platform fetch a file from a URL.

Runnable two ways:

1. Against a live Threat.Zone instance:
       export PUBLIC_API_TOKEN="<your-api-token>"
       export PUBLIC_API_BASE_URL="https://app.threat.zone/public-api"  # optional
       python examples/recipe_16_fetch_file_from_url.py <url> [output_dir]

2. Imported by tests/integration/test_examples.py, which runs main() against
   FakeThreatZoneAPI.

The plan needs the urlDownload permission. The script sends the file to the sandbox,
then saves it as a password-protected ZIP (password: infected).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from threatzone import FileTooLargeError, ThreatZone, UrlFetchError
from threatzone.types import UrlDownloadSubmission


def main(client: ThreatZone, url: str, output_dir: Path) -> UrlDownloadSubmission:
    """Submit the file at the URL, then save it as a ZIP. Return the new submission."""
    permissions = client.get_user_info().plan_permissions
    if permissions is None or not permissions.url_download:
        raise SystemExit("The plan has no urlDownload permission.")

    try:
        created = client.create_url_download_submission(
            url, private=True, auto_select_environment=True
        )
        print(created.uuid, created.filename, created.sha256, created.final_url)

        with client.download_url(url) as download:
            path = download.save(output_dir / download.filename)
            print(f"{download.file_name} ({download.size_bytes} bytes) -> {path}")
    except UrlFetchError as exc:
        print(f"Fetch failed: {exc.code} {exc.details}")
        raise
    except FileTooLargeError as exc:
        print(f"The file is larger than {exc.max_bytes} bytes.")
        raise
    return created


if __name__ == "__main__":
    api_key = os.environ.get("PUBLIC_API_TOKEN")
    if not api_key:
        raise SystemExit("PUBLIC_API_TOKEN env var is required to run this example live.")
    if len(sys.argv) < 2:
        raise SystemExit(
            "Usage: python examples/recipe_16_fetch_file_from_url.py <url> [output_dir]"
        )

    base_url = os.environ.get("PUBLIC_API_BASE_URL", "https://app.threat.zone/public-api")

    client = ThreatZone(api_key=api_key, base_url=base_url)
    try:
        main(client, sys.argv[1], Path(sys.argv[2] if len(sys.argv) > 2 else "."))
    finally:
        client.close()
