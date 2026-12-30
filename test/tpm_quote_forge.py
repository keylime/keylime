"""Build TPM 2.0 quotes signed by a software AK, to test quote verification without a TPM."""

import base64
import hashlib
import struct
from typing import Dict, Iterable, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from keylime.tpm import tpm2_objects

TPM_ALG_SHA256 = 0x000B


def make_ak(attrs: int = tpm2_objects.AK_EXPECTED_ATTRS) -> Tuple[rsa.RSAPrivateKey, bytes]:
    """Return an RSA key and its TPM2B_PUBLIC"""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    modulus = key.public_key().public_numbers().n.to_bytes(256, "big")
    tpmt = struct.pack(">HHI", tpm2_objects.TPM_ALG_RSA, TPM_ALG_SHA256, attrs)
    tpmt += struct.pack(">H", 0)  # authPolicy
    tpmt += struct.pack(">HHHHI", tpm2_objects.TPM2_ALG_NULL, tpm2_objects.TPM_ALG_RSASSA, TPM_ALG_SHA256, 2048, 0)
    tpmt += struct.pack(">H", len(modulus)) + modulus
    return key, struct.pack(">H", len(tpmt)) + tpmt


def _select_bytes(pcrs: Iterable[int]) -> bytes:
    mask = 0
    for pcr in pcrs:
        mask |= 1 << pcr
    return mask.to_bytes(3, "little")


def make_pcrblob(pcrs: Iterable[int], values: Dict[int, bytes], count: int = 1) -> bytes:
    """Build a tpm2-tools style pcrblob (TPML_PCR_SELECTION + TPML_DIGEST[])"""
    pcrs = sorted(pcrs)
    blob = struct.pack("<I", count)
    blob += struct.pack("<HB", TPM_ALG_SHA256, 3) + _select_bytes(pcrs) + b"\0\0"
    blob += b"\0" * 8 * 15
    digests = [values[p] for p in pcrs]
    chunks = [digests[i : i + 8] for i in range(0, len(digests), 8)]
    blob += struct.pack("<I", len(chunks))
    for chunk in chunks:
        blob += struct.pack("<I", len(chunk))
        for i in range(8):
            if i < len(chunk):
                blob += struct.pack("<H", len(chunk[i])) + chunk[i].ljust(64, b"\0")
            else:
                blob += struct.pack("<H", 0) + b"\0" * 64
    return blob


def make_quote(
    key: rsa.RSAPrivateKey,
    nonce: bytes,
    signed_pcrs: Iterable[int],
    values: Dict[int, bytes],
    blob_pcrs: Optional[Iterable[int]] = None,
    bad_signature: bool = False,
) -> str:
    """Build a 'r<quoteblob>:<sigblob>:<pcrblob>' quote.

    signed_pcrs is the selection in the signed TPMS_ATTEST; blob_pcrs (default: signed_pcrs) is the selection
    claimed in the unsigned pcrblob, which always carries the values of signed_pcrs.
    """
    signed_pcrs = sorted(signed_pcrs)
    blob_pcrs = signed_pcrs if blob_pcrs is None else sorted(blob_pcrs)
    ordered_values = [values[p] for p in signed_pcrs]
    pcr_digest = hashlib.sha256(b"".join(ordered_values)).digest()

    attest = struct.pack(">IH", tpm2_objects.TPM_GENERATED_VALUE, tpm2_objects.TPM_ST_ATTEST_QUOTE)
    attest += struct.pack(">H", 0)  # qualifiedSigner
    attest += struct.pack(">H", len(nonce)) + nonce  # extraData
    attest += struct.pack(">QIIB", 1000, 1, 1, 1)  # clockInfo
    attest += struct.pack(">Q", 0)  # firmwareVersion
    attest += struct.pack(">I", 1) + struct.pack(">HB", TPM_ALG_SHA256, 3) + _select_bytes(signed_pcrs)
    attest += struct.pack(">H", len(pcr_digest)) + pcr_digest

    signature = key.sign(hashlib.sha256(attest).digest(), padding.PKCS1v15(), Prehashed(hashes.SHA256()))
    if bad_signature:
        signature = bytes([signature[0] ^ 0xFF]) + signature[1:]
    sigblob = struct.pack(">HHH", tpm2_objects.TPM_ALG_RSASSA, TPM_ALG_SHA256, len(signature)) + signature

    pcrblob = make_pcrblob(blob_pcrs, dict(zip(blob_pcrs, ordered_values)))

    def b64(data: bytes) -> str:
        return base64.b64encode(data).decode()

    return f"r{b64(attest)}:{b64(sigblob)}:{b64(pcrblob)}"
