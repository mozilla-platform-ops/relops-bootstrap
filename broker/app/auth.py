"""
mTLS-forwarded-header authentication.

The GCP HTTPS Load Balancer terminates mTLS, validates the client cert chain
against the Trust Config (step-ca root + intermediate), and forwards parsed
cert info as request headers. We use:

  X-Client-Cert-Present         "true" / "false"
  X-Client-Cert-Chain-Verified  "true" / "false"
  X-Client-Cert-Error           empty or LB error code
  X-Client-Cert-Serial-Number   hex serial (audit + rate-limit key)
  X-Client-Cert-Leaf            base64-encoded leaf PEM

We parse the leaf cert ourselves and extract the SPIFFE URI from the SAN
extension because the LB's own SPIFFE parser silently drops URIs with
URL-encoded chars (e.g. `Mac%20mini` from %ComputerName%-expanded subjects).
The broker is more lenient: it URL-decodes the URI and accepts.

We do NOT re-verify the chain — the LB already did that against its
Trust Config. We DO verify the chain-verified header is "true".

Why mTLS-at-LB instead of JWT-signed-by-cert? macOS keychain ACL gates
SecKeyCreateSignature to network-stack helpers (configd, nehelper, ...).
Non-Apple binaries can't sign in-process, even as root from a LaunchDaemon.
mTLS routes the signing through SecureTransport / network framework, which
IS in that allowed-apps list.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from urllib.parse import unquote

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from .config import get_settings


class AuthError(Exception):
    pass


@dataclass(frozen=True)
class VerifiedIdentity:
    hostname: str
    role: str
    cert_serial: str  # hex; from the LB header — used for audit + rate-limit keying
    provisioner: str  # "<TYPE>:<name>" from the step-ca provisioner extension


def _decode_leaf(leaf_header: str) -> x509.Certificate:
    """The LB forwards the leaf as base64-encoded PEM. Strip newlines that
    some libraries insert into header values, then b64-decode."""
    cleaned = leaf_header.strip().replace("\n", "").replace("\r", "")
    try:
        der_or_pem = base64.b64decode(cleaned)
    except Exception as e:
        raise AuthError(f"X-Client-Cert-Leaf not valid base64: {e}") from e

    # GCP usually returns a PEM payload (with -----BEGIN/END----- lines)
    # base64-wrapped. Try PEM first; fall back to DER.
    try:
        return x509.load_pem_x509_certificate(der_or_pem)
    except ValueError:
        try:
            return x509.load_der_x509_certificate(der_or_pem)
        except ValueError as e:
            raise AuthError(f"X-Client-Cert-Leaf is neither PEM nor DER: {e}") from e


# step-ca writes this extension on every issuance (replacing any copy a template or CSR
# tried to supply) and keeps it across renewal: SEQUENCE { INTEGER type, OCTET STRING name,
# OCTET STRING credentialID, ... }. Unlike the CN and SANs, the requester can't choose it.
STEP_PROVISIONER_OID = x509.ObjectIdentifier("1.3.6.1.4.1.37476.9000.64.1")
# Provisioner types that issue worker identities here: JWK (tart hosts, runner) and SCEP.
ALLOWED_PROVISIONER_TYPES = {1: "JWK", 10: "SCEP"}


def _tlv(buf: bytes, i: int) -> tuple[int, bytes, int]:
    """One definite-length DER TLV at buf[i] -> (tag, value, next_index)."""
    if i + 2 > len(buf):
        raise AuthError("provisioner extension truncated")
    tag, length = buf[i], buf[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or i + n > len(buf):
            raise AuthError("provisioner extension has a bad length")
        length = int.from_bytes(buf[i : i + n], "big")
        i += n
    if i + length > len(buf):
        raise AuthError("provisioner extension truncated")
    return tag, buf[i : i + length], i + length


def _provisioner(cert: x509.Certificate) -> str:
    """'<TYPE>:<name>' from step-ca's provisioner extension, or AuthError."""
    try:
        der = cert.extensions.get_extension_for_oid(STEP_PROVISIONER_OID).value.value
    except x509.ExtensionNotFound as e:
        raise AuthError("cert has no step-ca provisioner extension") from e
    tag, body, end = _tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise AuthError("provisioner extension is not a SEQUENCE")
    tag, typ, i = _tlv(body, 0)
    if tag != 0x02 or not 0 < len(typ) <= 2:
        raise AuthError("provisioner extension type is not a small INTEGER")
    tag, name, _ = _tlv(body, i)
    if tag != 0x04:
        raise AuthError("provisioner extension name is not an OCTET STRING")
    kind = ALLOWED_PROVISIONER_TYPES.get(int.from_bytes(typ, "big"))
    if kind is None:
        raise AuthError(f"cert issued by provisioner type {int.from_bytes(typ, 'big')}")
    return f"{kind}:{name.decode('utf-8', 'replace')}"


def _extract_spiffe(cert: x509.Certificate, trust_domain: str) -> tuple[str, str]:
    """(hostname, role) from the cert's ONE SPIFFE ID in our trust domain.

    A cert must carry exactly one. Any URI SAN in the trust domain counts toward that,
    including malformed ones, matched case-insensitively and after URL-decoding, so a
    second identity can't sit beside the real one in any spelling.
    """
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    except x509.ExtensionNotFound as e:
        raise AuthError("cert has no SubjectAltName extension") from e

    uri_sans = san_ext.value.get_values_for_type(x509.UniformResourceIdentifier)
    domain_prefix = f"spiffe://{trust_domain}/".lower()
    host_prefix = f"spiffe://{trust_domain}/host/"
    ours = []
    for raw_uri in uri_sans:
        # URL-decode so `Mac%20mini` becomes `Mac mini`
        uri = unquote(raw_uri)
        if uri.lower().startswith(domain_prefix):
            ours.append(uri)
    if len(ours) != 1:
        raise AuthError(
            f"cert must carry exactly one spiffe://{trust_domain}/ URI, found {len(ours)}"
        )

    uri = ours[0]
    if not uri.startswith(host_prefix):
        raise AuthError(f"SAN URI does not match {host_prefix}<host>/role/<role>")
    parts = uri[len(host_prefix):].split("/")
    if len(parts) != 3 or parts[1] != "role" or not parts[0] or not parts[2]:
        raise AuthError(f"SAN URI does not match {host_prefix}<host>/role/<role>")
    return parts[0], parts[2]


def verify_mtls_headers(
    *,
    cert_present: str,
    chain_verified: str,
    cert_error: str,
    cert_leaf: str,
    serial_number: str,
) -> VerifiedIdentity:
    """
    Validate the LB-forwarded mTLS headers + the leaf cert. Returns the
    verified identity. Raises AuthError on any failure.
    """
    settings = get_settings()

    if cert_present.lower() != "true":
        raise AuthError("no client cert presented")
    if chain_verified.lower() != "true":
        raise AuthError(f"chain not verified (lb error: {cert_error or 'none'})")
    if not cert_leaf:
        raise AuthError("X-Client-Cert-Leaf header missing")

    leaf = _decode_leaf(cert_leaf)
    provisioner = _provisioner(leaf)
    hostname, role = _extract_spiffe(leaf, settings.spiffe_trust_domain)

    return VerifiedIdentity(
        hostname=hostname,
        role=role,
        cert_serial=serial_number or "unknown",
        provisioner=provisioner,
    )
