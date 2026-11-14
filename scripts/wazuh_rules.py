#!/usr/bin/env python3
"""Test and deploy the lab's Wazuh rules.

    .venv/bin/python scripts/wazuh_rules.py test       # run the test suite against the LIVE manager rules
    .venv/bin/python scripts/wazuh_rules.py deploy     # upload local + adopted rules, test, restart (rolls back on failure)
    .venv/bin/python scripts/wazuh_rules.py rootcheck  # run a real rootcheck scan (tuning check)

Rule files: rules/wazuh/local_rules.xml (hand-written) and rules/wazuh/adopted_rules.xml
(AI drafts deployed from the Validation HUD). Logic lives in validation/wazuh_deploy.py.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common.wazuh_api import WazuhAPI  # noqa: E402
from validation.wazuh_deploy import deploy, rootcheck_check, run_tests  # noqa: E402

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "test"
    api = WazuhAPI()
    if cmd == "test":
        sys.exit(0 if run_tests(api) else 1)
    if cmd == "deploy":
        sys.exit(0 if deploy(api) else 1)
    if cmd == "rootcheck":
        sys.exit(0 if rootcheck_check(api) else 1)
    print(__doc__)
    sys.exit(2)
