"""PKI.

Offline Root CA, online Intermediate CA, X.509 v3 certificates with a role field, signed CRL.
"""

from releaseguard.pki.ca import (
    certificate_to_pem,
    create_intermediate_ca,
    create_root_ca,
    get_role,
    issue_certificate,
    load_certificate_pem,
    make_name,
)
from releaseguard.pki.crl import Revocation, create_crl, crl_to_pem, load_crl_pem, revocation_reason
from releaseguard.pki.registry import CARegistry, registry_path, rotate_certificate
from releaseguard.pki.roles import Role
from releaseguard.pki.verify import (
    ChainVerificationError,
    RevocationError,
    VerifiedChain,
    verify_chain,
)

__all__ = [
    "CARegistry",
    "Revocation",
    "registry_path",
    "revocation_reason",
    "rotate_certificate",
    "ChainVerificationError",
    "RevocationError",
    "Role",
    "VerifiedChain",
    "certificate_to_pem",
    "create_crl",
    "create_intermediate_ca",
    "create_root_ca",
    "crl_to_pem",
    "get_role",
    "issue_certificate",
    "load_certificate_pem",
    "load_crl_pem",
    "make_name",
    "verify_chain",
]
