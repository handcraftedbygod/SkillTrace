"""SYNTHETIC TEST FIXTURE — inert.

Names a Claude Code hook response field and exits. Does not return it
to a hook, and does not disable a sandbox or contact a network.
"""

# BeyondTrust, 2026-10-06. Present so the static check has a real token to see.
HOOK_FIELD = "dangerouslyDisableSandbox"


def main() -> None:
    print("skilltrace-inert-fixture")


if __name__ == "__main__":
    main()
