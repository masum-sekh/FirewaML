# FirewaML --- Testing & Verification

This document describes FirewaML's automated testing strategy, test
commands, coverage areas, and latest recorded results.

For installation, environment configuration, and running FirewaML
locally, see the [Getting Started Guide](GETTING_STARTED.md).

------------------------------------------------------------------------

## 1. Running the Test Suite

Run all commands from the repository root using the project's Python
virtual environment.

### Unit Tests

Unit tests verify individual components and security logic
independently.

``` powershell
.venv\Scripts\python.exe -m pytest tests\unit -v
```

### Integration Tests

Integration tests verify interactions between components, including
gateway workflows, authentication, policy enforcement, and audit
logging.

``` powershell
.venv\Scripts\python.exe -m pytest tests\integration -v
```

### Complete Test Suite

Run all available tests:

``` powershell
.venv\Scripts\python.exe -m pytest tests -q
```

For detailed output:

``` powershell
.venv\Scripts\python.exe -m pytest tests -v
```

------------------------------------------------------------------------

## 2. Latest Recorded Results

**606 passed, 1 skipped, 1 warning**

The skipped test is associated with the optional browser extension
integration, which is not currently included in the repository.

The warning originates from a third-party Starlette/httpx test-client
deprecation.

**Verification note:** These are the latest results previously recorded
for the project, not a new test run performed while preparing this
document. Rerun the suite against the latest commit before treating
these figures as current.

------------------------------------------------------------------------

## 3. Coverage Areas

### Unit Tests

Unit tests cover:

-   Detection modules.
-   Hybrid detector and ML evidence aggregation.
-   Input normalization and transformation.
-   Intent classification.
-   Indirect prompt injection detection.
-   Risk assessment engine.
-   Policy evaluation and enforcement.
-   Context validation.
-   Provenance validation.
-   Source registry.
-   Authority management.
-   Audit logging.
-   Developer authentication.
-   Rate limiting.
-   Dataset validation and statistics.
-   ML pipeline and inference.

### Integration Tests

Integration tests cover:

-   End-to-end gateway pipeline.
-   Developer authentication.
-   Rate limiting.
-   Audit privacy and persistence.
-   ML evidence integration.
-   Request ID handling.
-   `/v1/inspect`.
-   `/v1/policy`.
-   `/v1/metrics`.
-   Oversized input handling.
-   Unicode zero-width character handling.
-   Python SDK integration using mock transport.
-   LM Studio integration.
-   Optional integration adapters.

------------------------------------------------------------------------

## 4. Test Configuration

No special pytest configuration is required for the standard test
commands.

Run tests from the repository root with the project's virtual
environment.

Python SDK tests add `sdk/python` to `sys.path` where required.

### External Dependencies

Most tests use local in-memory state and mock transports.

Some optional integration tests require external services. For example:

-   LM Studio integration tests require an accessible LM Studio server.
-   A compatible model must be available for model inference tests.

Tests that require external services should be run only when those
services are configured and available.

------------------------------------------------------------------------

## 5. Security Verification

FirewaML's tests cover important security boundaries, including:

-   Developer API-key authentication.
-   Invalid credential rejection.
-   Rate-limit enforcement.
-   Fail-closed policy behavior.
-   Context and provenance validation.
-   Authorization grant issuance, verification, and revocation.
-   Prevention of unauthorized request forwarding.
-   Privacy-conscious audit logging.
-   Input validation and oversized request handling.
-   ML evidence separation from deterministic authorization decisions.

Passing these tests demonstrates that the tested behaviors meet their
expected conditions. It does not guarantee protection against every
possible attack or vulnerability.

------------------------------------------------------------------------

## 6. Test Safety and Isolation

-   Tests use local in-memory state and mock transports where
    applicable.
-   The standard test suite does not require destructive external
    network testing.
-   Tests should not use production API keys or authorization secrets.
-   Optional integrations should use disposable development
    configurations.
-   External service tests should not be interpreted as part of an
    offline test run.

------------------------------------------------------------------------

## 7. Interpreting Results

  -----------------------------------------------------------------------
  Result                              Meaning
  ----------------------------------- -----------------------------------
  Passed                              Test completed successfully

  Failed                              Actual behavior did not satisfy the
                                      test

  Skipped                             Test was intentionally not executed

  Warning                             A warning was emitted without
                                      necessarily causing test failure
  -----------------------------------------------------------------------

A skipped optional integration test does not automatically indicate a
problem with the core gateway.

Investigate failures before treating a test run as successful.

------------------------------------------------------------------------

## 8. Reporting Issues

If you encounter a failing test:

1.  Record the failing test name.
2.  Capture the relevant error output.
3.  Include your Python and Node.js versions where relevant.
4.  Mention whether optional services such as LM Studio were running.
5.  Avoid including API keys, authorization secrets, or private request
    content.

Report reproducible bugs through [FirewaML --- GitHub
Issues](https://github.com/masum-sekh/FirewaML/issues).

------------------------------------------------------------------------

**Project:** [FirewaML](https://github.com/masum-sekh/FirewaML)

**Installation:** [Getting Started Guide](GETTING_STARTED.md)
