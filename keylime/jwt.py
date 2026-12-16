"""JWT signing capability for the V3 evidence verification API.

This module provides the verifier with the ability to sign a set of
claims as a JWT (RFC 7519) using a configured asymmetric signing key,
as specified by enhancement-133 (EAT/EAR signed results). It owns:

- algorithm policy: a denylist (``none`` and the symmetric HS* family)
  plus a structural requirement that the signing key is asymmetric;
- key loading from PEM files, with optional password-based decryption;
- key auto-generation and persistence when no key is configured;
- the standard claims (``iss``, ``iat``, ``nbf``, ``exp``, ``jti``)
  and the ``kid`` header, derived as an RFC 7638 JWK thumbprint.

The JWKS endpoint that publishes the public keys is a separate change.
Issuer identity is resolved by the verifier at startup, either from the
``jwt_issuer`` option or, when that is unset, derived from the verifier
TLS certificate's Subject Alternative Names (see ``derive_issuer``); a
signer constructed without an issuer refuses to sign.

The signer is initialized by the ``keylime_verifier`` entrypoint
(``keylime.cmd.verifier:main``) before workers are forked; the legacy
``cloud_verifier_tornado.main()`` path does not construct it.
"""

import base64
import errno
import fcntl
import ipaddress
import json
import os
import re
import stat
import tempfile
import time
import uuid
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from jwcrypto.common import JWException
from jwcrypto.jwk import JWK
from jwcrypto.jws import JWS

from keylime import keylime_logging

logger = keylime_logging.init_logging("jwt")

# Algorithm denylist: "none" disables signing entirely; HS* are symmetric
# and must never be used here (the public key is published via the JWKS
# endpoint, so a symmetric secret would be disclosed). Any asymmetric
# algorithm supported by jwcrypto is accepted.
DENIED_ALGORITHMS = frozenset({"none", "HS256", "HS384", "HS512"})

# Key types that may sign JWTs. "oct" (symmetric) is always rejected,
# independently of the algorithm string, so the symmetric family is
# closed by construction rather than by name matching alone. "AKP"
# (algorithm key pairs, e.g. ML-DSA) is admitted so that PQC keys work
# wherever the installed jwcrypto supports them: on builds without AKP
# support no such key can be constructed or imported in the first place,
# so the entry is inert there and the capability is gated by the library
# itself, not by a version check (same approach as the registrar's
# DevID support degrading on older python-cryptography).
ASYMMETRIC_KEY_TYPES = frozenset({"EC", "RSA", "OKP", "AKP"})

# Mapping of the algorithms we can auto-generate keys for, to the key
# type and curve/size parameters jwcrypto expects. This map is the only
# place algorithm-specific generation logic lives; adding a new family
# (e.g., ML-DSA once jwcrypto supports generating it) is one entry.
ALGORITHM_KEY_PARAMS: Dict[str, Tuple[str, Optional[str]]] = {
    "ES256": ("EC", "P-256"),
    "ES384": ("EC", "P-384"),
    "ES512": ("EC", "P-521"),
    "ES256K": (
        "EC",
        "secp256k1",
    ),  # RFC 8812 registers the curve as "secp256k1" (its SEC name); "P-256K" was the draft spelling
    "Ed25519": ("OKP", "Ed25519"),
    "Ed448": ("OKP", "Ed448"),
    "EdDSA": ("OKP", "Ed25519"),
    "RS256": ("RSA", None),
    "RS384": ("RSA", None),
    "RS512": ("RSA", None),
    "PS256": ("RSA", None),
    "PS384": ("RSA", None),
    "PS512": ("RSA", None),
}

# Curve required for each EC algorithm (RFC 7518); jwcrypto does not
# enforce the alg/curve binding itself. The curve lives in
# ALGORITHM_KEY_PARAMS above (single source for both checks and
# generation).

# Curves accepted for the EdDSA algorithm. RFC 8037 section 3.1 defines
# the EdDSA variant by the OKP key subtype and registers both Ed25519
# and Ed448, so an operator-provided Ed448 key signs with alg "EdDSA"
# like an Ed25519 one. RFC 9864 deprecates that polymorphic identifier in
# favor of the fully-specified names, which are preferred for new
# deployments and bind the key curve exactly; "EdDSA" stays accepted for
# compatibility (both subtypes still pass the probe-sign self-test).
# Auto-generation for "EdDSA" always produces Ed25519 (the map entry);
# Montgomery curves (X25519/X448) are key-agreement only and stay
# rejected.
EDDSA_CURVES = frozenset({"Ed25519", "Ed448"})

# Key generation parameters for RSA (auto-generation only; operator keys
# only need to pass the minimum modulus size below).
RSA_GENERATION_SIZE = 3072
# Reject smaller keys; warn at exactly this size. NIST IR 8547
# deprecates RSA-2048 for signing after 2030 and disallows it after
# 2035, so the intent is to raise this floor to 3072 in a future release.
MINIMUM_RSA_MODULUS_SIZE = 2048

# Token lifetime bounds (seconds).
DEFAULT_EXPIRATION_SECONDS = 300
MAXIMUM_EXPIRATION_SECONDS = 86400

# JWT "typ" header value (hardcoded per the design; not configurable).
TOKEN_TYPE = "JWT"

# Auto-generated key persistence location, relative to config.WORK_DIR.
AUTOGEN_KEY_DIRNAME = "signing"
AUTOGEN_KEY_FILENAME = "jwt_signing_key.pem"

# DNS names never used for a derived issuer: an identity built on localhost
# is no identity. A best-effort hygiene filter, not a security control --
# bypassing it requires the same root access that sets jwt_issuer directly.
# The comparison is case-insensitive and ignores a trailing dot (RFC 4343
# DNS semantics), so LOCALHOST and "localhost." are filtered like localhost.
LOCALHOST_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})


class JwtSigningError(Exception):
    """Raised when JWT signing cannot be performed or configured."""


class JwtKeyError(JwtSigningError):
    """Raised when a signing key file cannot be read or parsed."""


class JwtKeyFileAbsentError(JwtKeyError):
    """Raised when a signing key file does not exist.

    A subclass so the auto-generation path can distinguish an absent file
    (generate one) from a present-but-unreadable one (hard error). Callers
    that treat all key errors as fatal catch the JwtKeyError parent and
    are unaffected.
    """


class JwtKeyIncompatibleError(JwtSigningError):
    """Raised when a signing key does not match the configured algorithm.

    Carries the kid of the rejected key (when known) so callers can log
    the old/new kid pair around a regeneration.
    """

    def __init__(self, message: str, kid: Optional[str] = None) -> None:
        super().__init__(message)
        self.kid = kid


def _validate_algorithm(algorithm: str) -> str:
    """Check the algorithm against the denylist and return it (stripped).

    JOSE algorithm names are case-sensitive: only surrounding whitespace
    is removed, and an empty value is rejected.
    """
    if not algorithm or not algorithm.strip():
        raise JwtSigningError("jwt_signing_algorithm must not be empty")
    algorithm = algorithm.strip()
    if algorithm in DENIED_ALGORITHMS:
        raise JwtSigningError(
            f"JWT signing algorithm '{algorithm}' is not allowed: 'none' and symmetric (HS*) algorithms are denied"
        )
    return algorithm


# RFC 3986: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")

# RFC 1123 hostname, strictly: alphanumerics and hyphens per label (no
# leading/trailing hyphen), labels joined by dots, no other characters.
# One optional terminal dot is the absolute-FQDN spelling (RFC 1035) and
# is accepted. Applied before interpolating a DNS SAN into
# https://<host>:<port>, where any other character silently changes the
# shape of the resulting URL.
_HOSTNAME_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(rf"{_HOSTNAME_LABEL}(?:\.{_HOSTNAME_LABEL})*\.?")


def _validate_iss(value: str, source: str) -> None:
    """Reject issuer values that cannot appear in an ``iss`` claim.

    Control characters (C0/C1, including DEL), whitespace and empty
    values are rejected, and a colon-bearing value must be a valid
    URI per RFC 7519 StringOrURI (a scheme starting with a letter,
    per RFC 3986). This is the one rule every issuer path goes
    through, whether the value came from configuration or from a
    certificate SAN.
    """
    if not value:
        raise JwtSigningError(f"JWT issuer from {source} must not be empty")
    if any(ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0 or c.isspace() for c in value):
        raise JwtSigningError(
            f"JWT issuer from {source} is not a valid StringOrURI (contains control characters or whitespace): {value!r}"
        )
    if ":" in value:
        scheme = value.split(":", 1)[0]
        if _SCHEME_RE.fullmatch(scheme) is None:
            raise JwtSigningError(
                f"JWT issuer from {source} contains a colon but is not a valid URI (bad scheme): {value!r}; "
                "set jwt_issuer to a URI with a valid scheme"
            )


def _check_asymmetric(jwk: JWK) -> None:
    if jwk.get("kty") not in ASYMMETRIC_KEY_TYPES:
        raise JwtSigningError(
            f"JWT signing key must be an asymmetric key type (one of {sorted(ASYMMETRIC_KEY_TYPES)}), "
            f"got '{jwk.get('kty')}'"
        )


def _check_key_compatibility(jwk: JWK, algorithm: str) -> None:
    """Verify the key type and curve match the algorithm.

    For algorithms outside ALGORITHM_KEY_PARAMS this performs no static
    check: such algorithms require an operator-provided key and are
    validated by the probe-sign self-test at signer instantiation.
    """
    _check_asymmetric(jwk)

    params = ALGORITHM_KEY_PARAMS.get(algorithm)
    if params is None:
        return
    key_type, curve = params

    if jwk.get("kty") != key_type:
        raise JwtKeyIncompatibleError(
            f"JWT signing algorithm '{algorithm}' requires a {key_type} key, "
            f"but the configured key is {jwk.get('kty')}",
            kid=jwk.get("kid"),
        )

    if jwk.get("kty") == "EC":
        if jwk.get("crv") != curve:
            raise JwtKeyIncompatibleError(
                f"JWT signing algorithm '{algorithm}' requires an EC key on curve {curve}, " f"got {jwk.get('crv')}",
                kid=jwk.get("kid"),
            )
    elif jwk.get("kty") == "OKP":
        if algorithm == "EdDSA":
            if jwk.get("crv") not in EDDSA_CURVES:
                raise JwtKeyIncompatibleError(
                    f"JWT signing algorithm 'EdDSA' requires an OKP key on curve "
                    f"{' or '.join(sorted(EDDSA_CURVES))}, got {jwk.get('crv')}",
                    kid=jwk.get("kid"),
                )
        elif jwk.get("crv") != curve:
            raise JwtKeyIncompatibleError(
                f"JWT signing algorithm '{algorithm}' requires an OKP key on curve {curve}, got {jwk.get('crv')}",
                kid=jwk.get("kid"),
            )
    elif jwk.get("kty") == "RSA":
        modulus_size = _rsa_modulus_size(jwk)
        if modulus_size < MINIMUM_RSA_MODULUS_SIZE:
            raise JwtKeyIncompatibleError(
                f"JWT signing key RSA modulus size {modulus_size} bits is below the required "
                f"{MINIMUM_RSA_MODULUS_SIZE} bits",
                kid=jwk.get("kid"),
            )
        if modulus_size <= MINIMUM_RSA_MODULUS_SIZE:
            logger.warning(
                "JWT signing key uses a %d-bit RSA key; NIST IR 8547 deprecates RSA-2048 for signing after 2030 "
                "and disallows it after 2035, consider a larger key",
                modulus_size,
            )


def _rsa_modulus_size(jwk: JWK) -> int:
    n = jwk.export_public(as_dict=True).get("n", "")
    modulus = base64.urlsafe_b64decode(n + "=" * (-len(n) % 4))
    return int.from_bytes(modulus, "big").bit_length()


def _probe_sign(jwk: JWK, algorithm: str) -> None:
    """Sign and verify a dummy payload with the production key.

    This is the authoritative compatibility gate: it proves jwcrypto can
    actually sign with this key under this algorithm (e.g. it rejects an
    X25519 key offered for EdDSA), including for algorithms outside the
    static map. Costs one signature at startup.
    """
    try:
        jws = JWS(json.dumps({"probe": True}))
        # The configured algorithm is the whole JWS policy here: jwcrypto's
        # default allowed list omits families the library can still sign
        # (BP256R1, for one), which would fail the probe for a working key.
        jws.allowed_algs = [algorithm]
        jws.add_signature(jwk, alg=algorithm, protected=json.dumps({"alg": algorithm}))
        token = jws.serialize(compact=True)
        verifier = JWS()
        verifier.allowed_algs = [algorithm]
        verifier.deserialize(token)
        verifier.verify(jwk.public())
    except (JWException, ValueError, TypeError, NotImplementedError, AttributeError) as e:
        raise JwtKeyIncompatibleError(
            f"JWT signing self-test failed: algorithm '{algorithm}' cannot sign with the configured key: {e}",
            kid=jwk.get("kid"),
        ) from e


def _prepare_key_dir(key_dir: str) -> None:
    """Ensure the signing-key directory exists with mode 0700, owned by us,
    and recorded durably in its parent.

    A freshly created directory is created at a TEMPORARY path within
    its parent, mode-set there via mkdtemp's explicit chmod (which
    bypasses the process umask), and atomically renamed into place, so
    the final path never holds a partially initialized directory --
    under umask 0277 a direct makedirs-then-chmod leaves mode 0500 in
    the crash window, which the existing-directory repair does not
    cover. A pre-existing directory is validated
    for owner and mode BEFORE any repair: the group/world policy applies
    to the directory as it was found, so repairing first would launder a
    group-accessible stranded directory into acceptance. The directory
    must also be owned by the verifier's effective user (mode alone gives
    false assurance: another owner can replace the stored key and the
    lock file regardless of who can read them). A directory with no owner
    permissions at all -- mode 000, a crash between creation and the
    chmod, or a umask-0777 creator -- is repaired via that ownership,
    after passing the policy checks; a deliberately restricted directory
    that keeps any owner bit is left alone. The parent directory is
    synced on EVERY path, not just after creation: a creator that died
    before its own sync leaves the entry's durability unproven, and the
    next start must not treat directory existence as proof of it.
    """
    if os.path.isdir(key_dir):
        try:
            dir_stat = os.stat(key_dir)
            mode = stat.S_IMODE(dir_stat.st_mode)
        except OSError as e:
            raise JwtKeyError(f"cannot inspect JWT signing key directory {key_dir}: {e}") from e
        if dir_stat.st_uid != os.geteuid():
            raise JwtKeyError(
                f"JWT signing key directory {key_dir} is owned by uid {dir_stat.st_uid} but the verifier runs as "
                f"uid {os.geteuid()}; its owner can replace the stored key and lock file, so the verifier must "
                f"own the directory. Run: chown {os.geteuid()} {key_dir}"
            )
        # The group/world check runs on the mode as found: repairing a
        # stranded directory first would silently wipe the very group bits
        # it is rejected for.
        if mode & 0o077:
            raise JwtKeyError(
                f"JWT signing key directory {key_dir} must not be group/world accessible (mode {mode:o}); "
                f"run: chmod 700 {key_dir}"
            )
        if not mode & 0o700:
            # Owner bits entirely absent is the stranded-creation case (a
            # umask-0777 crash between the mkdir and the chmod) -- the
            # group and world bits were already rejected above, so this
            # branch is exactly mode 000. A deliberately restricted
            # directory that keeps ANY owner bit never gets here: its
            # persist fails with the usual clear error instead.
            try:
                os.chmod(key_dir, 0o700)
            except OSError as e:
                raise JwtKeyError(
                    f"cannot restore owner permissions on JWT signing key directory {key_dir}: {e}"
                ) from e
    else:
        # The directory is created at a TEMPORARY path first, mode-fixed
        # there, then atomically renamed into place. Creating directly at
        # the final path and chmod-ing afterwards leaves a window (under
        # umask 0277, mode 0500 appears between mkdir and chmod) that the
        # existing-directory repair below does not cover -- it only
        # repairs mode 000, not mode 0500, because a partially-permitted
        # directory may be deliberate. With the temp-then-rename pattern,
        # the directory is never visible at its final path in a partially
        # initialized state.
        parent = os.path.dirname(key_dir) or "."
        try:
            # WORK_DIR is provisioned by the config module at verifier
            # startup, before this code runs. Creating it here would
            # produce an ancestor directory whose own entry is not
            # fsynced: a crash could silently lose the whole signing
            # tree. If the parent is missing, mkdtemp fails with a
            # clear error and the operator fixes the working directory
            # instead.
            tmp_dir = tempfile.mkdtemp(dir=parent, prefix=".signing.tmp.")
            try:
                os.chmod(tmp_dir, 0o700)
                os.rename(tmp_dir, key_dir)
            except OSError as e:
                try:
                    os.rmdir(tmp_dir)
                except OSError:
                    pass
                if os.path.isdir(key_dir):
                    # Another process won the race and published the
                    # directory while we were preparing our temp. Its
                    # directory is validated by the existing-directory
                    # branch on the NEXT call, but we validate here too:
                    # falling through without checks would accept an
                    # unknown state. The same owner/mode rules apply.
                    _prepare_key_dir(key_dir)
                else:
                    raise
            else:
                # The rename succeeded: this process owns the only
                # directory at the final path. Fall through to the sync.
                pass
        except OSError as e:
            raise JwtKeyError(f"cannot create JWT signing key directory {key_dir}: {e}") from e
    # Sync the parent so the directory entry itself is durable, on every
    # path: the rename sync in _persist_key covers the key INSIDE this
    # directory, not the entry of the directory in its parent. Running on
    # every path also retries a creator's sync when it died before its
    # own -- directory existence alone proves nothing about durability.
    # Filesystems without directory fsync support (ENOTSUP/EINVAL) only
    # warn. Nothing has been written into the directory yet at this point,
    # so a real I/O error is a safe, retryable startup failure.
    try:
        parent_fd = os.open(os.path.dirname(key_dir) or ".", os.O_RDONLY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    except OSError as e:
        if e.errno in (errno.ENOTSUP, errno.EINVAL):
            logger.warning("could not fsync the parent of JWT signing key directory %s: %s", key_dir, e)
        else:
            raise JwtKeyError(
                f"cannot sync the parent of the JWT signing key directory {key_dir} ({e}). Nothing was written "
                f"into the directory yet; restore storage health and restart to retry."
            ) from e


def _remove_temp_key_file(path: str) -> None:
    """Best-effort removal of a temporary key file after a failed persist.

    Never raises: a cleanup failure must not mask the persistence error
    that triggered it.
    """
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        logger.warning("could not remove temporary JWT signing key file %s: %s", path, e)


def _persist_key(jwk: JWK, path: str) -> None:
    """Persist a key to ``path`` atomically, with restrictive permissions.

    The file mode is enforced by mechanism (mkstemp plus chmod plus
    atomic replace), never by the process umask. The directory is created
    0700 if absent; a pre-existing looser directory is rejected. The
    directory is OPENED for the post-rename sync before anything is
    written: a directory that can be written but no longer read
    (mode 0300 passes the mode and owner checks) would otherwise make
    the sync fail with EACCES after the key was already replaced,
    sacrificing the previous key on the way to a failure a pre-check
    could have caught. The rename is followed by a directory fsync on
    that pre-opened descriptor so a crash cannot lose it (a lost rename
    surfaces as file absence, which regenerates a new
    key — recoverable, but a silent kid rotation).
    """
    key_dir = os.path.dirname(path)
    if not key_dir:
        raise JwtKeyError(
            f"JWT signing key persistence path {path!r} must include a directory component; "
            f"a bare filename would break the same-filesystem atomic rename"
        )
    _prepare_key_dir(key_dir)

    # Open the directory ahead of any write: the post-rename fsync needs
    # it readable, and finding that out after the replace -- with the
    # previous key already gone -- is the expensive way.
    try:
        dir_fd = os.open(key_dir, os.O_RDONLY)
    except OSError as e:
        raise JwtKeyError(
            f"cannot open the JWT signing key directory {key_dir} for syncing ({e}). Nothing was written; "
            f"make the directory readable and restart to retry."
        ) from e
    try:
        try:
            fd, tmp_path = tempfile.mkstemp(dir=key_dir, prefix=".jwt_signing_key.")
        except OSError as e:
            raise JwtKeyError(f"cannot create a temporary file in the JWT signing key directory {key_dir}: {e}") from e
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(jwk.export_to_pem(private_key=True, password=None))
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
        except OSError as e:
            _remove_temp_key_file(tmp_path)
            raise JwtKeyError(f"cannot persist the JWT signing key to {path}: {e}") from e
        except BaseException:
            _remove_temp_key_file(tmp_path)
            raise

        # fsync the pre-opened directory so the rename itself survives a
        # crash. Some filesystems (older NFS, some FUSE mounts) do not
        # support directory fsync and return ENOTSUP/EINVAL even though
        # the rename succeeded: that documented unsupported-operation case
        # stays a warning, because the key is already in place and usable.
        # Any other error is a real I/O failure: the replacement already
        # happened, so the write cannot be rolled back -- the error says
        # exactly that instead of implying anything is still intact.
        try:
            os.fsync(dir_fd)
        except OSError as e:
            if e.errno in (errno.ENOTSUP, errno.EINVAL):
                logger.warning("could not fsync JWT signing key directory %s: %s", key_dir, e)
            else:
                raise JwtKeyError(
                    f"the JWT signing key at {path} was replaced but its directory {key_dir} could not be synced "
                    f"({e}): the new key is already in place, the previous one no longer exists, and the crash "
                    f"durability of the replacement is unconfirmed. Restore storage health and restart."
                ) from e
    finally:
        os.close(dir_fd)


def _set_kid(jwk: JWK) -> JWK:
    """Set the RFC 7638 SHA-256 JWK thumbprint as the key's kid.

    The thumbprint is a pure function of the public key, so it is stable
    across re-provisioning of the same key material. The JWKS endpoint
    derives its kids with the same library call.
    """
    jwk["kid"] = jwk.thumbprint()
    return jwk


def load_signing_key(
    path: str, password: Optional[str] = None, algorithm: str = "ES256", *, follow_symlinks: bool = True
) -> JWK:
    """Load a PEM-encoded private signing key.

    Raises JwtKeyError if the file cannot be read or parsed (including a
    wrong or missing password, a public key or certificate offered as a
    key, or a key type the installed jwcrypto does not support), never
    regenerates anything. Group/world-accessible key files are rejected
    even when the OS would allow reading them, and so are files owned by
    someone other than the running user: the verifier typically runs as
    root and reads any 0600 file regardless of owner, so the mode check
    alone would accept a key planted by a local user with write access
    to the key's directory. The path must resolve to a regular file (a
    FIFO or device node is rejected before anything is read).

    On an operator-chosen path (the default), symlinks are followed —
    standard key-delivery layouts such as Kubernetes Secret volumes and
    certbot's live/ directories publish files as symlinks, and refusing
    them would close nothing: anyone able to plant a symlink in the
    key's directory can replace the file itself. The resolved target is
    still protected: the regular-file and permission checks run on the
    opened file descriptor, so the object checked is always the object
    read, and the resolved path is logged. Callers owning the path
    (the auto-generated key) pass ``follow_symlinks=False`` so a
    symlink there — where the verifier controls the directory — is
    refused.
    """
    algorithm = _validate_algorithm(algorithm)

    # Open first, without blocking: the fstat below then rejects FIFOs,
    # devices and directories before any data is read, and every check
    # operates on the open file descriptor rather than the path (no
    # stat/open swap window). O_NOFOLLOW is applied only when the caller
    # owns the path; see the docstring.
    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if not follow_symlinks:
        open_flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, open_flags)
    except FileNotFoundError as e:
        raise JwtKeyFileAbsentError(f"JWT signing key file {path} does not exist") from e
    except OSError as e:
        hint = "" if follow_symlinks else " (symlinks are refused on this path)"
        raise JwtKeyError(f"cannot open JWT signing key file {path}{hint}: {e}") from e
    try:
        key_stat = os.fstat(fd)
        if not stat.S_ISREG(key_stat.st_mode):
            raise JwtKeyError(
                f"JWT signing key file {path} is not a regular file; refusing to read it "
                f"(a FIFO, socket or device would block or read indefinitely)"
            )
        mode = stat.S_IMODE(key_stat.st_mode)
        if mode & 0o077:
            raise JwtKeyError(
                f"JWT signing key file {path} must not be group/world accessible (mode {mode:o}); "
                f"run: chmod 600 {path}"
            )
        if key_stat.st_uid != os.geteuid():
            raise JwtKeyError(
                f"JWT signing key file {path} is owned by uid {key_stat.st_uid} but the verifier runs as "
                f"uid {os.geteuid()}; refusing to sign with a key the running user does not own "
                f"(it may have been planted). Run: chown {os.geteuid()} {path}"
            )
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        pem = b"".join(chunks)
    except OSError as e:
        raise JwtKeyError(f"cannot read JWT signing key file {path}: {e}") from e
    finally:
        os.close(fd)

    try:
        jwk = JWK.from_pem(pem, password=password.encode() if password else None)
    except (ValueError, JWException, TypeError, UnsupportedAlgorithm) as e:
        raise JwtKeyError(
            f"cannot load JWT signing key from {path} (wrong password, not a valid PEM private key, "
            f"or a key type the installed jwcrypto does not support?): {e}"
        ) from e

    if not jwk.has_private:
        raise JwtKeyError(
            f"JWT signing key file {path} contains no private key material (a public key or certificate?)"
        )

    _set_kid(jwk)
    _check_key_compatibility(jwk, algorithm)
    real_path = os.path.realpath(path)
    resolved = f" (symlink to {real_path})" if real_path != path else ""
    logger.info("loaded JWT signing key %s%s, kid=%s", path, resolved, jwk.get("kid"))
    return jwk


def generate_signing_key(algorithm: str = "ES256", persist_path: Optional[str] = None) -> JWK:
    """Generate a signing key appropriate for ``algorithm``.

    Only algorithms in ALGORITHM_KEY_PARAMS can be auto-generated; for
    any other algorithm the operator must provide a key via
    jwt_signing_key. If ``persist_path`` is given, the key is persisted
    atomically with restrictive permissions. The generated key passes the
    sign self-test before it is returned or persisted.
    """
    algorithm = _validate_algorithm(algorithm)

    params = ALGORITHM_KEY_PARAMS.get(algorithm)
    if params is None:
        raise JwtSigningError(
            f"cannot auto-generate a JWT signing key for algorithm '{algorithm}': "
            f"set jwt_signing_key to an operator-provided key, or extend the algorithm key-type map"
        )
    key_type, curve = params

    if key_type == "EC":
        jwk = JWK.generate(kty="EC", crv=curve)
    elif key_type == "OKP":
        jwk = JWK.generate(kty="OKP", crv=curve)
    elif key_type == "RSA":
        jwk = JWK.generate(kty="RSA", size=RSA_GENERATION_SIZE)
    else:
        # No silent fallback: a new key family needs explicit generation
        # support here (e.g. AKP keys take alg= instead of crv=), otherwise
        # a map entry would quietly persist a wrong key type.
        raise JwtSigningError(
            f"no key generation support for key type '{key_type}' (algorithm '{algorithm}'); "
            f"extend generate_signing_key alongside the algorithm key-type map"
        )

    _set_kid(jwk)
    # The sign self-test runs before persistence: a candidate that cannot
    # sign must never reach the disk, so a failing probe leaves the previous
    # key -- and its kid -- untouched instead of silently rotating them.
    _probe_sign(jwk, algorithm)
    if persist_path:
        _persist_key(jwk, persist_path)
        logger.info("generated new JWT signing key %s, kid=%s", persist_path, jwk.get("kid"))
    return jwk


def derive_issuer(certificate: x509.Certificate, port: int) -> str:
    """Derive the JWT issuer from a certificate's Subject Alternative Names.

    URI SANs win over DNS SANs and are used verbatim (a URI SAN is an
    explicit identity intent, e.g. a SPIFFE ID, and is not a hostname --
    localhost filtering does not apply). Otherwise the first
    non-localhost DNS SAN becomes ``https://<host>:<port>``. A DNS entry
    that parses as an IPv6 literal is skipped: brackets would be needed
    to build a valid URL from it. IP SANs are the last resort: an IPv4
    SAN becomes ``https://<ip>:<port>`` and an IPv6 SAN becomes
    ``https://[<ipv6>]:<port>`` (brackets per RFC 3986). They are not
    filtered -- localhost included -- because an IP is a valid, if not
    production-ideal, issuer, and CI and test environments commonly use
    IP-only certificates. When nothing usable is found, JwtSigningError
    is raised with a remediation naming ``jwt_issuer``.
    """
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as e:
        raise JwtSigningError(
            "cannot derive the JWT issuer: the verifier TLS certificate carries no "
            "Subject Alternative Name extension; set jwt_issuer in the [verifier] section"
        ) from e

    for uri in san.get_values_for_type(x509.UniformResourceIdentifier):
        # RFC 5280 requires a URI SAN to have a scheme; _validate_iss also
        # accepts colon-free strings for explicit jwt_issuer settings
        # (RFC 7519 StringOrURI allows them), so the scheme requirement
        # is enforced here, not there. A URI SAN without a colon is not a
        # valid candidate: it is skipped, not fatal.
        try:
            _validate_iss(uri, "the certificate's URI SAN")
        except JwtSigningError:
            continue
        if ":" not in uri:
            continue
        return uri

    for dns in san.get_values_for_type(x509.DNSName):
        if dns.lower().rstrip(".") in LOCALHOST_NAMES:
            continue
        try:
            parses_as_ip = ipaddress.ip_address(dns)
        except ValueError:
            parses_as_ip = None
        if parses_as_ip is not None and parses_as_ip.version == 6:
            continue
        # A DNS SAN is a hostname, and it is interpolated into
        # https://<host>:<port>. The entry is validated AS A HOSTNAME before
        # interpolation, not just as a StringOrURI: values like
        # 'verifier.example/path' pass every character-level check and
        # produce a URL whose authority has no port. One rule per label:
        # RFC 1123 alphanumerics and hyphen (no leading/trailing hyphen),
        # labels joined by dots, one optional terminal dot, no other
        # characters.
        #
        # An entry that fails any check is SKIPPED, not fatal: a
        # certificate can carry a mix of unusable and usable SANs
        # (keylime's own CA emits the build hostname alongside a
        # loopback IP), and one bad entry must not block the IP fallback
        # below. The error only fires when no SAN of any kind is usable.
        try:
            _validate_iss(dns, "the certificate's DNS SAN")
        except JwtSigningError:
            continue
        if ":" in dns:
            continue
        if _HOSTNAME_RE.fullmatch(dns) is None:
            continue
        return f"https://{dns}:{port}"

    for ip_san in san.get_values_for_type(x509.IPAddress):
        if isinstance(ip_san, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            # A network SAN (e.g. 192.0.2.0/24) is not an individual
            # address and cannot become a URL authority. Skip it.
            continue
        if ip_san.version == 6:
            return f"https://[{ip_san}]:{port}"
        return f"https://{ip_san}:{port}"

    raise JwtSigningError(
        "cannot derive the JWT issuer: no usable Subject Alternative Name was found on the "
        "verifier TLS certificate (a URI SAN, a non-localhost DNS SAN that is a valid hostname, "
        "or an IP SAN); set jwt_issuer in the [verifier] section, or provide a certificate "
        "with a usable Subject Alternative Name"
    )


@contextmanager
def _autogen_key_lock(autogen_path: str) -> Iterator[None]:
    """Serialize signing-key resolution across processes sharing the path.

    An exclusive flock is held for the whole load-or-generate decision, so
    concurrent verifier processes using the same working directory
    (multiple instances on one host, or a restart overlapping a dying
    process) converge on a single key instead of each generating their
    own and silently rotating the kid on the next restart. The lock lives
    next to the key file, holds no secrets, and is released by the kernel
    when the holder dies — there are no stale locks to clean up. The lock
    file is opened without following symlinks, its permissions are
    established before the lock is taken (a creator that died under a
    restrictive umask may have left it mode 000; the mode is repaired from
    the descriptor, or by path from the file's owner when the file cannot
    be opened at all), and a contended lock is logged before the blocking
    wait.
    """
    key_dir = os.path.dirname(autogen_path) or "."
    _prepare_key_dir(key_dir)
    lock_path = os.path.join(key_dir, f".{os.path.basename(autogen_path)}.lock")
    lock_fd = _open_lock_file(lock_path)
    try:
        # Repair before locking: without this, a mode-000 file left by a
        # crashed creator would stay unusable for every later start, since
        # the winner of the lock could never have opened the file to fix it.
        try:
            os.fchmod(lock_fd, 0o600)
        except OSError as e:
            raise JwtKeyError(f"cannot set permissions on the JWT signing key lock file {lock_path}: {e}") from e
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            logger.info("waiting for another process to release the JWT signing key lock %s", lock_path)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
            except OSError as e:
                raise JwtKeyError(f"cannot lock the JWT signing key lock file {lock_path}: {e}") from e
        except OSError as e:
            raise JwtKeyError(f"cannot lock the JWT signing key lock file {lock_path}: {e}") from e
        yield
    finally:
        os.close(lock_fd)


def _open_lock_file(lock_path: str) -> int:
    """Open the shared lock file, repairing a mode broken by a crashed creator.

    The creation mode (0600) is masked by the process umask: under umask
    0777 the file starts as mode 000, which not even its owner can open. A
    process that dies before repairing the mode leaves such a file behind
    and a fresh ``open`` on it fails with EACCES. Repair is still possible:
    ``chmod`` needs ownership of the file, not read access to it. The lock
    file is never unlinked, so every process always opens the same
    published inode.
    """
    try:
        return os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as e:
        if e.errno == errno.EACCES:
            try:
                os.chmod(lock_path, 0o600)
                return os.open(lock_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
            except OSError as repair_error:
                raise JwtKeyError(
                    f"cannot open the JWT signing key lock file {lock_path} and cannot repair its mode "
                    f"(a previous process may have died mid-creation): {repair_error}"
                ) from e
        raise JwtKeyError(f"cannot open the JWT signing key lock file {lock_path}: {e}") from e


def _confirm_key_recorded(autogen_path: str) -> None:
    """Re-confirm that the key's directory entry is durable before reuse.

    A previous run may have replaced the key and stopped at its rename
    fsync: the file is visible, but a load that trusts directory
    existence silently absorbs the writer's failed durability check (the
    parent sync covers only the entry of the signing directory, not the
    key's entry inside it). Retrying the sync here closes that window:
    filesystems without directory fsync support keep their warning, and
    anything else fails the boot BEFORE the key is used. Nothing was
    written on this path, so the next start simply retries.
    """
    key_dir = os.path.dirname(autogen_path) or "."
    try:
        dir_fd = os.open(key_dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as e:
        if e.errno in (errno.ENOTSUP, errno.EINVAL):
            logger.warning("could not fsync JWT signing key directory %s: %s", key_dir, e)
        else:
            raise JwtKeyError(
                f"cannot confirm the JWT signing key at {autogen_path} is durably recorded in {key_dir} "
                f"(a previous start may have stopped at its rename fsync). The key file itself is intact and "
                f"nothing was written; restore storage health and restart to retry."
            ) from e


def resolve_signing_key(
    configured_path: Optional[str],
    password: Optional[str],
    algorithm: str = "ES256",
    autogen_path: Optional[str] = None,
) -> JWK:
    """Resolve the signing key from configuration.

    With jwt_signing_key set, the operator's key is loaded (any failure
    is fatal). Otherwise, the auto-generated key is loaded from
    ``autogen_path`` when present, or generated and persisted when
    absent; the whole decision runs under a cross-process lock so
    concurrent verifiers sharing the path converge on one key. Any
    present-but-unusable file is a hard error -- unreadable,
    unparseable, or incompatible with the configured algorithm,
    including via the probe for algorithms outside the map.
    Regeneration happens only when the file does not exist, so the kid
    can never rotate without an explicit operator action: removing the
    file or introducing an operator-provided key.
    """
    algorithm = _validate_algorithm(algorithm)

    if configured_path:
        return load_signing_key(configured_path, password, algorithm)

    if password:
        logger.warning(
            "jwt_signing_key_password is set but jwt_signing_key is empty; "
            "the password only applies to an operator-provided key file and is ignored for auto-generated keys"
        )

    if autogen_path is None:
        raise JwtSigningError("no JWT signing key configured and no auto-generation path given")

    with _autogen_key_lock(autogen_path):
        try:
            jwk = load_signing_key(autogen_path, None, algorithm, follow_symlinks=False)
            # For algorithms outside the map, load_signing_key performed no
            # static compatibility check; probe now so an incompatible key
            # fails HERE, with the remediation message, instead of at signer
            # construction after startup committed to the key file.
            if algorithm not in ALGORITHM_KEY_PARAMS:
                _probe_sign(jwk, algorithm)
            _confirm_key_recorded(autogen_path)
            return jwk
        except JwtKeyFileAbsentError:
            pass
        except JwtKeyIncompatibleError as e:
            raise JwtKeyError(
                f"the persisted JWT signing key {autogen_path} is not compatible with the configured algorithm "
                f"'{algorithm}' (kid={e.kid}: {e}). Nothing is regenerated while the file exists, so the kid "
                f"does not rotate silently: remove the file to generate a new key for this algorithm, or set "
                f"jwt_signing_key to a key that works with it."
            ) from e
        except JwtKeyError as e:
            raise JwtKeyError(
                f"the persisted JWT signing key {autogen_path} exists but cannot be loaded "
                f"(it may be corrupt, or its permissions are wrong). Remove the file to regenerate a key, "
                f"or restore a valid key. Error: {e}"
            ) from e

        jwk = generate_signing_key(algorithm, persist_path=autogen_path)
        logger.info("generated new JWT signing key %s, kid=%s", autogen_path, jwk.get("kid"))
        return jwk


class JwtSigner:
    """Signs claim sets as compact JWTs.

    The signer owns the standard claims and the full protected header:
    caller-supplied ``iss``/``iat``/``nbf``/``exp``/``jti`` values are
    overwritten, and no caller-supplied header material is honored.
    The issuer is fixed at construction (the verifier resolves it at
    startup, from configuration or the TLS certificate's SANs); a
    signer without one refuses to sign. The signer keeps its own key,
    rebuilt from the caller's parameters at construction, so later
    changes to the caller-side JWK object cannot move the signer to
    another key or kid.
    """

    def __init__(
        self,
        signing_key: JWK,
        algorithm: str = "ES256",
        issuer: Optional[str] = None,
        expiration_seconds: int = DEFAULT_EXPIRATION_SECONDS,
    ) -> None:
        algorithm = _validate_algorithm(algorithm)

        if isinstance(expiration_seconds, bool) or not isinstance(expiration_seconds, int) or expiration_seconds <= 0:
            raise JwtSigningError(f"JWT expiration must be a positive number of seconds, got {expiration_seconds!r}")
        if expiration_seconds > MAXIMUM_EXPIRATION_SECONDS:
            raise JwtSigningError(
                f"JWT expiration {expiration_seconds}s exceeds the maximum of {MAXIMUM_EXPIRATION_SECONDS}s"
            )

        # The signer works on its own key, so the checks, the kid it stamps
        # and everything it sign()s refer to one frozen key even if the
        # caller mutates the caller-side JWK after construction. The key is
        # rebuilt from its exported parameters rather than deepcopy-ed:
        # jwcrypto caches a native private-key handle once the key has
        # signed (the probe runs first), and on the declared dependency
        # floors that handle cannot be deep-copied -- a TypeError after
        # the key file is already persisted, with the verifier half
        # through its first boot. Rebuilding from the parameters returns
        # a JWK without any cached handle, and keeps the thumbprint and
        # kid identical.
        try:
            signing_key = JWK.from_json(signing_key.export())
        except (JWException, ValueError, TypeError) as e:
            raise JwtSigningError(f"failed to rebuild the JWT signing key for exclusive signer use: {e}") from e

        _check_asymmetric(signing_key)
        _check_key_compatibility(signing_key, algorithm)
        _probe_sign(signing_key, algorithm)

        # Unconditional: the kid is always the RFC 7638 thumbprint, even
        # for directly-constructed signers, so token and JWKS kids can
        # never diverge.
        _set_kid(signing_key)

        self._key = signing_key
        self._algorithm = algorithm
        if issuer is not None:
            _validate_iss(issuer, "configuration")
        self._issuer = issuer
        self._expiration_seconds = expiration_seconds

    @property
    def algorithm(self) -> str:
        return self._algorithm

    @property
    def issuer(self) -> Optional[str]:
        return self._issuer

    @issuer.setter
    def issuer(self, value: str) -> None:
        _validate_iss(value, "configuration")
        self._issuer = value

    @property
    def kid(self) -> Optional[str]:
        kid = self._key.get("kid")
        return str(kid) if kid is not None else None

    def public_jwk(self) -> Dict[str, Any]:
        """Return the signer's public key as a fully-formed JWK dict.

        The dict carries the RFC 7638 thumbprint as ``kid``, ``use: "sig"``,
        and the configured algorithm as ``alg`` — everything a JWKS entry
        needs. Private parameters are excluded by construction: the key is
        first reduced to its public parameters via ``.public()``, and
        ``export_public`` on the result is defense-in-depth (``export``
        would carry no private parameters either once the key is already
        public). Keeping the export here, next to the denylist and key-type
        checks that guard this key, means no consumer can accidentally
        leak private material by reaching into the signer's internals.
        """
        jwk = self._key.public()
        jwk["use"] = "sig"
        jwk["alg"] = self._algorithm
        exported: Dict[str, Any] = jwk.export_public(as_dict=True)
        return exported

    def sign(self, claims: Dict[str, Any]) -> str:
        """Produce a compact JWT carrying ``claims`` plus the standard claims."""
        if not self._issuer:
            raise JwtSigningError(
                "JWT signer has no issuer configured; set jwt_issuer in the [verifier] section before signing"
            )

        now = int(time.time())
        payload = dict(claims)
        payload.update(
            {
                "iss": self._issuer,
                "iat": now,
                "nbf": now,
                "exp": now + self._expiration_seconds,
                "jti": str(uuid.uuid4()),
            }
        )

        protected: Dict[str, str] = {"alg": self._algorithm, "typ": TOKEN_TYPE}
        kid = self._key.get("kid")
        if kid:
            protected["kid"] = str(kid)

        try:
            # allow_nan=False keeps non-finite numbers out of the serialized
            # payload: without it, json.dumps admits NaN/Infinity, producing
            # a token a strict JSON consumer cannot parse. The ValueError
            # maps to JwtSigningError like any other serialization failure.
            jws = JWS(json.dumps(payload, allow_nan=False))
            # Only the configured algorithm is ever allowed on the wire here,
            # for the same reason as in the probe.
            jws.allowed_algs = [self._algorithm]
            jws.add_signature(self._key, alg=self._algorithm, protected=json.dumps(protected))
            return str(jws.serialize(compact=True))
        except (JWException, ValueError, TypeError) as e:
            raise JwtSigningError(f"failed to sign JWT: {e}") from e
