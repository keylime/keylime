from keylime import api_version, config, keylime_logging
from keylime.common.migrations import apply
from keylime.mba import mba
from keylime.mba.elchecking import policies
from keylime.models import da_manager, db_manager
from keylime.shared_data import initialize_shared_memory
from keylime.web import VerifierServer

logger = keylime_logging.init_logging("verifier")


def _log_startup_info() -> None:
    mode = config.get("verifier", "mode", fallback="pull")
    logger.info("Starting Keylime verifier in %s mode...", mode.upper())

    # Temporary warning when enabling push mode
    if mode == "push":
        logger.warning(
            "Push mode is experimental. Please report issues at "
            "https://github.com/keylime/keylime/issues/?q=label:push-mode"
        )

    # registrar_ip/registrar_port are unused since v6.4.0 and will be removed
    # in the next major release
    for option, default in (("registrar_ip", "127.0.0.1"), ("registrar_port", "8891")):
        if config.get("verifier", option, fallback=default) != default:
            logger.warning(
                "The 'verifier.%s' option is deprecated and unused: the verifier does "
                "not communicate with the registrar (since v6.4.0). The option will be "
                "removed with the next major release.",
                option,
            )

    # Log REST API versions supported by the verifier
    api_version.log_api_versions(logger)

    # Inform user when a new config file version is available
    config.check_version("verifier", logger=logger)


def main() -> None:
    _log_startup_info()

    # If we are configured to auto-migrate the DB, check if there are any migrations to perform
    if config.has_option("verifier", "auto_migrate_db") and config.getboolean("verifier", "auto_migrate_db"):
        apply("cloud_verifier")

    # Explicitly load and initialize measured boot components
    mba.load_imports()

    # A measured boot policy name that is not registered is an operator error. Fail
    # fast here so a misspelled name cannot silently accept an empty reference state
    # and let attestation pass at run time.
    mb_policy_name = config.get("verifier", "measured_boot_policy_name", fallback="accept-all")
    if policies.get_policy(mb_policy_name) is None:
        raise ValueError(f"Unknown measured boot policy name configured: {mb_policy_name!r}")

    # Prepare to use the cloud_verifier database
    db_manager.make_engine("cloud_verifier")
    # Prepare backend for durable attestation, if configured
    da_manager.make_backend("verifier")

    # Initialize shared memory BEFORE creating server instance
    # This MUST happen before VerifierServer() instantiation and worker forking
    logger.info("Initializing shared memory manager in main process before server creation")
    initialize_shared_memory()

    # Start HTTP server
    server = VerifierServer()
    server.start_multi()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        logger.exception(e)
