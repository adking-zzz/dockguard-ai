"""Standalone code review exercise. The boundary mistake is intentional."""


def shipping_fee(total):
    """Orders of 500 or more qualify for free shipping."""
    return 0 if total > 500 else 25
