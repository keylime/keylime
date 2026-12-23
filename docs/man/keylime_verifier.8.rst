================
keylime_verifier
================

----------------------------------------------
Keylime verifier service for agent attestation
----------------------------------------------

:Manual section: 8
:Author: Keylime Developers
:Date: September 2025

SYNOPSIS
========

**keylime_verifier**

(Most operations require root privileges, use with sudo)

DESCRIPTION
===========

The verifier is a long-running service that attests registered agents.
Optionally, it performs measured boot evaluation and durable attestation.
The service does not accept command-line options; its behavior is configured
via configuration files and environment variables, and it is managed by
keylime tenant.

CONFIGURATION
=============

Primary configuration is read from ``/etc/keylime/verifier.conf`` (or an override via env).
All options are under the ``[verifier]`` section.

Essentials:
- **mode**: Attestation mode (``pull`` or ``push``). Default: ``pull``
- **uuid**: Unique identifier for this verifier instance
- **ip**, **port**: Bind address and HTTP port. Use a concrete address to limit
  the verifier to one interface, ``0.0.0.0`` to listen on all IPv4 interfaces,
  or ``::`` to listen on all IPv6 interfaces (which also accepts IPv4 on
  dual-stack hosts).
- **registrar_ip**, **registrar_port**: Former registrar endpoint.
  **DEPRECATED**: Unused since version 6.4.0, as the verifier no longer
  communicates with the registrar. These options will be removed with the next
  major release.
- **enable_agent_mtls**: Enable mTLS with agents and tenant
- **tls_dir**: TLS material location

  - ``generate``: auto-generate CA, client and server keys/certs under ``$KEYLIME_DIR/cv_ca``
  - ``default``: use existing materials under ``$KEYLIME_DIR/cv_ca``

- **server_key**, **server_key_password**, **server_cert**: Server TLS files
- **client_key**, **client_key_password**, **client_cert**: Client TLS files
- **trusted_client_ca**, **trusted_server_ca**: CA lists
- **database_url**: SQLAlchemy URL; value ``sqlite`` maps to ``$KEYLIME_DIR/cv_data.sqlite``
- **database_pool_sz_ovfl**: Pool size, overflow (non-sqlite)
- **auto_migrate_db**: Apply DB migrations on startup
- **num_workers**: Number of worker processes (``0`` = CPU count)
- **max_workers**: Maximum worker processes; actual count is ``min(cpu_count, max_workers)`` (``0`` = no limit, default ``16``)
- **exponential_backoff**, **retry_interval**, **max_retries**: Retry behavior for agent comm
- **quote_interval**: Time between integrity checks (seconds)
- **max_upload_size**: Upload size limit (bytes)
- **request_timeout**: Agent request timeout (seconds)
- **shutdown_drain_timeout**: Max time (seconds) to wait for in-flight operations during shutdown
- **jwt_signing_key**: PEM private key used to sign the JWT attestation results of the
  evidence verification API's planned signed response (the API does not return signed results
  yet: configuring a key and an issuer alone does not enable them). Empty auto-generates a key
  under ``$KEYLIME_DIR/signing/jwt_signing_key.pem`` (ES256 by default), reused across restarts while it stays
  compatible with ``jwt_signing_algorithm`` (an incompatible change is a startup error:
  remove the key file to generate a new key for it, or point ``jwt_signing_key`` at a compatible key);
  the file must be a regular file with mode 0600, owned by the user the verifier runs as (set
  ownership before restarting the verifier)
- **jwt_signing_key_password**: Password to decrypt ``jwt_signing_key``, if the key file is
  encrypted (only applies to operator-provided keys; auto-generated keys are unencrypted).
  Prefer the ``KEYLIME_VERIFIER_JWT_SIGNING_KEY_PASSWORD`` environment variable, which keeps the
  value verbatim: the configuration file representation cannot preserve passwords with leading
  or trailing spaces, or surrounded by double quotes
- **jwt_signing_algorithm**: JWT signing algorithm (default: ``ES256``). ``none`` and the
  symmetric HS256/HS384/HS512 family are always rejected; algorithm names are case-sensitive
- **jwt_issuer**: Issuer URI for the ``iss`` claim of signed attestation results.
  When empty, the issuer is derived at startup from the verifier TLS certificate's Subject
  Alternative Names: a URI SAN is used verbatim (a URI SAN is explicit identity intent,
  e.g. a SPIFFE ID), otherwise a usable DNS SAN becomes ``https://<host>:<https_port>``
  (FQDNs preferred over short hostnames; the ``localhost`` domain is never used), and
  an IP SAN is the last resort (unspecified, link-local, multicast and reserved
  addresses are skipped; loopback addresses are never used as an issuer, including their IPv4-embedded spellings:
  mapped, IPv4-compatible, and NAT64).
  A certificate that yields no usable issuer does not stop the verifier while nothing
  consumes signed results: startup proceeds with a warning, and signing is refused
  until ``jwt_issuer`` is set (setting it takes effect only after a restart). A
  certificate whose Subject Alternative Name extension cannot be parsed at all
  (duplicate extension, an unsupported general-name type, malformed ASN.1) is a
  certificate error, not a missing identity: startup aborts. A single-label hostname
  (e.g. the system's short hostname) is still a usable issuer when no FQDN is present.
  Set ``jwt_issuer`` explicitly for production deployments
  and when running behind a reverse proxy, to avoid pinning an issuer that rotates with
  certificate renewal
- **jwt_expiration_seconds**: Lifetime of signed attestation results in seconds (default:
  ``300``)
- **measured_boot_policy_name**, **measured_boot_imports**, **measured_boot_evaluate**: measured boot policy settings
- **severity_labels**, **severity_policy**: revocation severity config
- **ignore_tomtou_errors**: handle ToMToU IMA entries (bool)
- **durable_attestation_import** and related **persistent_store_url**, **transparency_log_url**,
  **time_stamp_authority_url**, **time_stamp_authority_certs_path**, **persistent_store_format**,
  **persistent_store_encoding**, **transparency_log_sign_algo**, **signed_attributes**: durable attestation
- **require_allow_list_signatures**: require signed allowlists (bool)

JWKS ENDPOINT
=============

The verifier serves its public signing key(s) at
``GET /.well-known/jwks.json`` in standard JWK Set format (RFC 7517);
``HEAD`` is supported as well and returns the same headers without a
body. The
endpoint is public (no client certificate required over TLS) and serves
public key material only. The response carries ``Content-Type:
application/jwk-set+json``, a hardcoded ``Cache-Control: max-age=300,
public`` header, and ``Access-Control-Allow-Origin: *`` (public key
material). Requests carrying a nonempty malformed ``Authorization``
header receive HTTP 401 on this endpoint, as on the other public GET
routes; an empty header value is treated as an absent header.

The ``max-age=300`` header is the freshness lifetime of the served key set:
a cache that can reach the verifier serves a copy no older than five
minutes. Refreshing on an unknown ``kid`` is relying-party policy -- an
HTTP cache does not inspect tokens, so that refresh must bypass
intervening caches while the old set is still fresh. RFC 9111 lets a
disconnected cache serve a stale response, so a removed key can stay
available beyond five minutes; a hard key-removal deadline is a consumer
policy, not something the header enforces. A relying party that fetches the key set only
once (the trustee KBS reads ``trusted_jwk_sets`` at startup and never
re-fetches) retains a removed key until it restarts; key rotation requires
notifying such consumers. The endpoint also serves the key while the
verifier runs unsigned (no usable issuer): the key itself is real, and it
persists across restarts as long as the key file survives them (an
auto-generated key on nonpersistent storage is regenerated, and tokens
signed with the earlier key will no longer verify), so a relying party
that fetches it before ``jwt_issuer`` is set will verify tokens once
signing resumes.

Relying parties fetch the JWKS over HTTPS and must trust the verifier's
TLS certificate. With the default generated CA (``tls_dir = generate``),
import the CA certificate into the relying party's system trust store or
point its TLS library at the CA file; common JWKS clients, including the
trustee KBS, offer no configuration option for a custom CA. The configured
URL must be the full ``/.well-known/jwks.json`` path; a bare issuer URL is
not a valid key source.

ENVIRONMENT
===========

- **KEYLIME_VERIFIER_CONFIG**: Path to verifier.conf (highest priority)
- **KEYLIME_LOGGING_CONFIG**: Path to logging.conf
- **KEYLIME_DIR**: Working directory (default: ``/var/lib/keylime``)
- **KEYLIME_TEST**: ``on/true/1`` enables testing mode (looser checks; WORK_DIR becomes CWD)

FILES
=====

- ``/etc/keylime/verifier.conf``
- ``/etc/keylime/logging.conf``
- ``$KEYLIME_DIR/cv_data.sqlite`` (when ``database_url = sqlite``)
- ``$KEYLIME_DIR/cv_ca`` (when ``tls_dir = default`` or ``generate``)
- systemd unit: ``keylime_verifier.service``

RUNTIME
=======

Start from system install:

.. code-block:: bash

   sudo keylime_verifier

Start as a systemd service:

.. code-block:: bash

    systemctl enable --now keylime_verifier

Open firewall ports (adjust if you changed ports):

.. code-block:: bash

    firewall-cmd --add-port 8881/tcp
    firewall-cmd --runtime-to-permanent

NOTES
=====

- Verifier initializes measured boot components on startup.
- With ``tls_dir = generate``, the verifier creates CA/keys/certs in ``$KEYLIME_DIR/cv_ca`` used by other components.

SEE ALSO
========

**keylime_registrar**\(8), **keylime_tenant**\(1), **keylime_agent**\(8), **keylime_push_model_agent**\(8)

BUGS
====

Report bugs at https://github.com/keylime/keylime/issues
