Agent Revocation
================

.. warning::
    This page is still under development and not complete. It will be so until
    this warning is removed.

Webhook delivery retries
------------------------

When webhook revocation notifications are enabled, the verifier retries connection
failures, request timeouts, and HTTP responses other than 200 or 202. The verifier's
``max_retries`` option limits the total number of attempts, including the first
request. The ``retry_interval`` and ``exponential_backoff`` options determine the
delay between attempts; no delay is added after the last failed attempt.

During shutdown, a worker starting in shutdown mode makes at most three attempts
and caps each retry delay at two seconds. TLS errors remain terminal and require
checking the peer certificate and verifier TLS configuration. If delivery attempts
are exhausted, the verifier logs the failure.

A request timeout or lost response does not prove that the receiver failed to
process the event. Webhook receivers should therefore tolerate repeated copies of
the same revocation notification.
