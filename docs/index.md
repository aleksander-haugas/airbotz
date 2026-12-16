# AirBotz documentation

**A FreeBSD-first host security, network visibility and system auditing platform.**

AirBotz is a native FreeBSD security and operations project. It combines host security auditing, SSH authentication monitoring, optional passive network observation, PF address management, vulnerability intelligence, filesystem integrity verification and service inventory.

The project is under active development. It is not declared production-ready. Documentation distinguishes implemented capabilities from incomplete work, optional features and operational limitations.

## Start here

- [Current project status](PROJECT_STATUS.md) — implementation status, validated areas and remaining work.
- [Project plan](AIRBOTZ_PROJECT_PLAN.md) — architecture, product principles and longer-term roadmap.
- [Operator manual](OPERATOR_MANUAL.md) — service operation, status interpretation and recovery guidance.
- [Commands reference](COMMANDS.md) — CLI commands, build targets and operational workflows.
- [Testing guide](TESTING.md) — test targets, fixtures, optional tests and validation boundaries.

## Security and operations

- [SSH security guide](SSH_SECURITY_GUIDE.md) — SSH audit controls, effective configuration assessment, detection and recovery.
- [PF operator guide](PF_OPERATOR_CONTRACT.md) — PF ownership, managed tables, verification, drift and recovery boundaries.
- [Service discovery](SERVICE_DISCOVERY.md) — FreeBSD rc.d inventory and service-state limitations.
- [BSM audit inventory](BSM_AUDIT_INVENTORY.md) — host audit configuration and metadata observations.
- [Configuration upgrade and rollback](CONFIG_UPGRADE_ROLLBACK.md) — controlled upgrade and recovery procedure.

## Architecture

- [Audit engine design](AUDIT_ENGINE_DESIGN.md)
- [Interfaces and IPC](INTERFACES.md)
- [Qt 6 dashboard](GUI_QT6.md)
- [Normalized event contract](NORMALIZED_EVENT_CONTRACT.md)

## Operational safety

AirBotz separates observation, assessment, policy and enforcement. Discovering a service does not mean it should be enabled. Service-specific security assessment and hardening must precede any enablement decision.

Audit results and detection findings are evidence for operator review; they are not automatically proof of compromise. A successful build or test run is not a production-readiness certification.

The daemon's privileged actions and host configuration changes remain subject to explicit operator policy. The documentation does not authorize enabling services, changing SSH/PF configuration or restarting system services.
