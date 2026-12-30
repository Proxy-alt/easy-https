# Self-assessment against developers.home-assistant.io/docs/core/integration-quality-scale/checklist

This is a self-assessment, not a rating awarded by Home Assistant. `todo` marks rules that are not met yet.

rules:
  # ------------------------------- Bronze -------------------------------
  action-setup:
    status: todo
    comment: >-
      `renew_certificates` is registered in `async_setup_entry`; the rule asks for `async_setup`.
  appropriate-polling:
    status: exempt
    comment: >-
      Static local PKI certificate generation and process management integration — polling device state does not apply.
  brands:
    status: todo
    comment: >-
      No brand icon yet. CI skips the HACS brands check.
  common-modules:
    status: done
    comment: >-
      Shared constants and attributes centralized in `const.py`.
  config-flow-test-coverage:
    status: done
    comment: >-
      `tests/test_config_flow.py` covers `user` step, password validation, IP address validation, and options flow.
  config-flow:
    status: done
    comment: >-
      Full UI setup flow (`config_flow.py`) prompting for Root password, HA IP address list, step-ca toggle, and additional domains.
  dependency-transparency:
    status: done
    comment: >-
      Uses only `cryptography`, which Home Assistant itself provides, so `manifest.json` lists no requirements.
  docs-actions:
    status: done
    comment: >-
      Service descriptions and parameters fully documented in `strings.json` and `services.yaml`.
  docs-triggers:
    status: exempt
    comment: No custom triggers defined.
  docs-conditions:
    status: exempt
    comment: No custom conditions defined.
  docs-high-level-description:
    status: done
    comment: Documented in `README.md`.
  docs-installation-instructions:
    status: done
    comment: Documented in `README.md`.
  docs-removal-instructions:
    status: done
    comment: Documented in `README.md`.
  entity-event-setup:
    status: exempt
    comment: >-
      Entities do not subscribe to events.
  entity-unique-id:
    status: done
    comment: >-
      Unique IDs generated using entry ID prefix for all sensors, buttons, and switches.
  has-entity-name:
    status: done
    comment: >-
      `_attr_has_entity_name = True` enabled across all entities.
  runtime-data:
    status: done
    comment: >-
      `entry.runtime_data` holds typed `EasyHTTPSRuntimeData` dataclass (HA 2024.x+ standard).
  test-before-configure:
    status: exempt
    comment: >-
      There is no device or service to connect to. Input is validated.
  test-before-setup:
    status: done
    comment: >-
      Setup entry verifies directory access and PKI key generation before returning success.
  unique-config-entry:
    status: done
    comment: >-
      `_async_current_entries` check prevents duplicate integration instances.

  # ------------------------------- Silver -------------------------------
  action-exceptions:
    status: done
    comment: >-
      Service calls raise `ServiceValidationError` on failure.
  config-entry-unloading:
    status: done
    comment: >-
      `async_unload_entry` gracefully unloads platforms, stops step-ca background process, and cleans up runtime data.
  docs-configuration-parameters:
    status: done
    comment: Documented in `README.md`.
  docs-installation-parameters:
    status: done
    comment: Documented in `README.md`.
  entity-unavailable:
    status: done
    comment: >-
      `available` state accurately reflects certificate availability on disk.
  integration-owner:
    status: done
    comment: >-
      `@Proxy-alt` in `manifest.json`.
  log-when-unavailable:
    status: todo
    comment: >-
      Sensors log a parse failure on every update instead of once.
  parallel-updates:
    status: done
    comment: >-
      `PARALLEL_UPDATES = 0` set across all entity platform modules.
  reauthentication-flow:
    status: done
    comment: >-
      Asks for the Root CA password when the Root CA has to sign again. Covered by `tests/test_setup.py`.
  test-coverage:
    status: todo
    comment: >-
      Coverage is not measured; the rule asks for more than 95%.

  # -------------------------------- Gold ---------------------------------
  devices:
    status: done
    comment: >-
      `DeviceInfo` attaches all entities to a single "Easy HTTPS Certificate Authority" device representation in HA.
  diagnostics:
    status: done
    comment: >-
      `diagnostics.py` exports diagnostic snapshot with sensitive root password and private key redaction verified in `tests/test_diagnostics.py`.
  discovery-update-info:
    status: exempt
    comment: No network discovery protocol applies.
  discovery:
    status: exempt
    comment: Manual local integration.
  docs-data-update:
    status: done
    comment: >-
      Renewal behaviour is under Known Limitations in `README.md`.
  docs-examples:
    status: done
    comment: Documented in `README.md`.
  docs-known-limitations:
    status: done
    comment: Documented in `README.md`.
  docs-supported-devices:
    status: exempt
    comment: >-
      No devices are integrated.
  docs-supported-functions:
    status: todo
    comment: >-
      `README.md` does not list the entities.
  docs-troubleshooting:
    status: done
    comment: Documented in `README.md`.
  docs-use-cases:
    status: todo
    comment: >-
      Not documented yet.
  dynamic-devices:
    status: exempt
    comment: >-
      Only one device, created at setup.
  entity-category:
    status: done
    comment: >-
      `EntityCategory.DIAGNOSTIC` set for certificate expiration sensors; `EntityCategory.CONFIG` set for renewal button and step-ca switch.
  entity-device-class:
    status: todo
    comment: >-
      The expiration sensors set a unit but no device class.
  entity-disabled-by-default:
    status: done
    comment: Primary entities enabled by default.
  entity-translations:
    status: todo
    comment: >-
      Entity names are hard-coded instead of using translation keys.
  exception-translations:
    status: todo
    comment: >-
      Exception messages are not translatable.
  icon-translations:
    status: todo
    comment: >-
      Entities hard-code their icons, so `icons.json` is not used.
  reconfiguration-flow:
    status: todo
    comment: >-
      Settings are changed in the options flow; there is no reconfigure step.
  repair-issues:
    status: done
    comment: >-
      A repair issue explains why step-ca is not running.
  stale-devices:
    status: exempt
    comment: >-
      Only one device, removed with the entry.

  # ------------------------------ Platinum -------------------------------
  async-dependency:
    status: todo
    comment: >-
      Cryptography runs in the executor, but some small file reads still happen in the event loop.
  inject-websession:
    status: exempt
    comment: >-
      The integration makes no HTTP requests.
  strict-typing:
    status: todo
    comment: >-
      No type checker runs in CI.
