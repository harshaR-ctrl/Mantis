# MANTIS — Technical Documentation

MANTIS is a prototype for **Quantum-Resistant Delegated Financial Authority (QR-DFA)**. It ensures that an AI agent can execute a financial action only when the complete chain of authority is valid and the exact transaction intent is authorized.

## Documentation

1. [Workflow](01_workflow.md) — end-to-end user and system flow.
2. [Technology Stack](02_tech_stack.md) — technologies and their responsibilities.
3. [Architecture](03_architecture.md) — components, boundaries, and data flow.
4. [Execution Pipeline](04_execution_pipeline.md) — ordered verification and decision pipeline.
5. [Master Build Prompt](05_master_build_prompt.md) — a structured prompt for an AI coding assistant.

## Core security principle

**Cryptography and deterministic policy rules make the authorization decision. AI provides an additional risk signal; it never overrides a failed signature or policy check.**

## Prototype boundary

The hackathon prototype runs locally on one CPU-only laptop. It uses simulated agents and simulated settlement: it does not connect to banking rails or move real money.

## Core algorithms

- **ML-DSA-65** — post-quantum digital signatures for mandates, delegations, and transaction intents.
- **ML-KEM-768** — post-quantum key establishment for agent-to-gateway sessions.
- **SHA3-256** — hash-linked audit events.
- **AES-256-GCM** — authenticated encryption where application data needs encryption.
