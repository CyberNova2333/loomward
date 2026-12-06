# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of LoomWard and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
"""TLS policy for authenticated private-repository metadata downloads."""
import ssl


class TlsPolicyError(ValueError):
    """Non-retryable TLS 1.3 / X25519MLKEM768 runtime or proxy policy failure."""


def private_source_context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        context.set_groups("X25519MLKEM768")
    except (AttributeError, ValueError, ssl.SSLError, NotImplementedError) as error:
        raise TlsPolicyError(
            "Private source HTTPS requires TLS 1.3 and X25519MLKEM768; "
            "select a capable Python/OpenSSL runtime with LOOMWARD_PYTHON_BIN."
        ) from error
    return context
