"""via_processor.py

Simple utilities to parse and validate a VIA string formatted as:
    UID|pw|SECRET_KEY_2FA

Where SECRET_KEY_2FA is a base32-encoded TOTP secret (from 2FA setup).

Provides:
  - parse_via_input(s): returns dict with keys 'uid','pw','secret_key'
  - process_via_input(s): returns (True, data) or (False, error_message)
  - generate_otp(secret_key): returns 6-digit TOTP code

Dependencies: pyotp (for TOTP code generation)
"""
from typing import Dict, Tuple

__all__ = ["parse_via_input", "process_via_input", "generate_otp"]


def parse_via_input(s: str) -> Dict[str, str]:
    """Parse a VIA input string `UID|pw|SECRET_KEY_2FA`.

    SECRET_KEY_2FA is a base32-encoded TOTP secret from 2FA setup.
    Strips whitespace around parts. Raises ValueError on malformed input.
    """
    if not isinstance(s, str):
        raise ValueError("input must be a string")

    parts = s.split("|")
    if len(parts) != 3:
        raise ValueError("input must contain exactly 3 parts separated by '|'")

    uid, pw, secret_key = (p.strip() for p in parts)

    return {"uid": uid, "pw": pw, "secret_key": secret_key}


def _validate_parsed(data: Dict[str, str]) -> Tuple[bool, str]:
    """Basic validation rules for parsed data.

    - `uid` must be non-empty
    - `pw` must be non-empty
    - `secret_key` should be base32 (optional but recommended for auto-gen)
    """
    if not data.get("uid"):
        return False, "UID trống"
    if not data.get("pw"):
        return False, "Password trống"

    # secret_key may be empty; if provided, will be validated when generating OTP
    return True, "OK"


def process_via_input(s: str) -> Tuple[bool, Dict[str, str] or str]:
    """Parse and validate input string.

    Returns:
      - (True, data_dict) on success
      - (False, error_message) on failure
    """
    try:
        data = parse_via_input(s)
    except ValueError as exc:
        return False, str(exc)

    ok, msg = _validate_parsed(data)
    if not ok:
        return False, msg

    return True, data


def generate_otp(secret_key: str) -> str:
    """Generate a 6-digit TOTP code from a base32 secret key.

    Returns the code as a string (zero-padded to 6 digits).
    Raises ValueError if secret_key is invalid or pyotp is not installed.
    """
    if not secret_key or not secret_key.strip():
        raise ValueError("secret_key cannot be empty")

    try:
        import pyotp
    except ImportError:
        raise ValueError("pyotp not installed; run `pip install pyotp`")

    try:
        totp = pyotp.TOTP(secret_key.strip().upper())
        code = totp.now()
        return code
    except Exception as e:
        raise ValueError(f"Invalid 2FA secret key: {e}")


if __name__ == "__main__":
    # Quick manual tests
    samples = [
        "user1|secret|JBSWY3DPEBLW64TMMQ======",  # example base32 secret
        " user2 | pass | ",
        "badformat",
    ]

    for s in samples:
        ok, out = process_via_input(s)
        if ok:
            print("OK:", out)
            # try to gen OTP if secret is present
            if out.get("secret_key"):
                try:
                    otp = generate_otp(out["secret_key"])
                    print(f"  OTP: {otp}")
                except Exception as e:
                    print(f"  OTP gen failed: {e}")
        else:
            print("ERR:", out)
