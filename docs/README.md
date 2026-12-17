# Black Vault documentation

**Current candidate:** 0.2.0-rc.1. Current architecture and dated candidate evidence take precedence over historical sprint plans.

## Current architecture and security

- [As-built architecture](architecture/Architecture.md)
- [Desktop security architecture](architecture/DESKTOP_SECURITY_ARCHITECTURE.md)
- [Threat model](security/THREAT_MODEL.md)
- [Biometric security model](security/BIOMETRIC_SECURITY_MODEL.md)
- [Desktop development](../desktop/README.md)

## Engineering audits

- [4 October 2026 codebase audit](engineering/CODEBASE_AUDIT_2026-10-04.md) — locking, error handling, cleanup and local verification.

## Candidate and final sprints

- [v0.2.0 release-candidate notes](release/RELEASE_0.2.0_RC1.md)
- [v0.2.0 validation and promotion status](release/v0.2.0-validation.md)
- [Current packaged-app manual acceptance](release/v0.2.0-manual-acceptance.md)
- [Cross-platform support and CI policy](release/CROSS_PLATFORM_SUPPORT.md)
- [Sprint 11 — acceptance and scope](sprints/sprint-11/SPRINT_11_RELEASE_ACCEPTANCE.md)
- [Sprint 12 — release preparation](sprints/sprint-12/SPRINT_12_RELEASE_PREPARATION.md)

## Secure sharing and transfer

The Rust cryptographic/parser foundation and identity/contact management exist. Native package export/import, Received Vaults and durable replay tracking remain future implementation work.

- [Secure sharing implementation and security guide](architecture/SECURE_SHARING_EXECUTION_GUIDE.md) — ordered coding-AI milestones, security invariants and acceptance gates.
- [Milestone 0 audit and design decisions](architecture/SECURE_SHARING_MILESTONE_0_DECISIONS.md) — verified implementation baseline, storage limits and decisions for trust integrity, package creation and replay-safe acceptance.
- [Secure Transfer Protocol](security/SECURE_TRANSFER_PROTOCOL.md)
- [Transfer Threat Model](security/TRANSFER_THREAT_MODEL.md)
- [Implementation status and existing phase plan](architecture/SECURE_SHARING_IMPLEMENTATION_PLAN.md)

## Historical evidence

- [v0.1.0 validation](release/v0.1.0-validation.md) — preserved release-specific counts and evidence.
- [Historical release-candidate acceptance](release/RELEASE_0.1.0.md)
- [Sprint 10 completion](sprints/sprint-10/SPRINT_10_COMPLETION.md), [security review](sprints/sprint-10/SPRINT_10_SECURITY_REVIEW.md), [fault injection](sprints/sprint-10/SPRINT_10_FAULT_INJECTION.md) and [macOS checklist](sprints/sprint-10/SPRINT_10_MACOS_RC_CHECKLIST.md)
- [Sprint 09 guide](sprints/sprint-09/SPRINT_09_COMPLETION_GUIDE.md)
- [Sprint 08](sprints/sprint-08/SPRINT_08_NESTED_FILE_MANAGEMENT.md), [Sprint 07](sprints/sprint-07/SPRINT_07_FILE_MANAGEMENT.md), [Sprint 06](sprints/sprint-06/SPRINT_06_NESTED_VAULT_WORKSPACE.md)
- [Sprint 05](sprints/sprint-05/SPRINT_05_EXAMPLES_VAULT_LIFECYCLE.md), [Sprint 04 lock](sprints/sprint-04/SPRINT_04_AUTO_LOCK.md) and [import screening](sprints/sprint-04/SPRINT_04_IMPORT_SCREENING.md)
- [Sprint 03](sprints/sprint-03/SPRINT_03_AUTH_EXPERIENCE.md), [Sprint 02](sprints/sprint-02/SPRINT_02_VAULT_FOUNDATION.md), [Sprint 01](sprints/sprint-01/SPRINT_01_DESKTOP_FOUNDATION.md)

Older notes are historical progression and may contain superseded plans. See [legacy boundary](../legacy/README.md), [project summary](project/PROJECT_SUMMARY.md) and [engineering rules](AGENTS.md).
