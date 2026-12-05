# Project Context: Trivy - Installer & Scanner

## Purpose and boundaries

This independent MIT-licensed Azure Pipelines extension installs the official Trivy CLI and executes native scans. It is a tool adapter, not a vulnerability database, remediation engine, or implementation of Trivy. Native report content is preserved. The companion Gradle plugin and the independent Vulnerability Reports extension are separate products and not dependencies. Consult README.md and docs/TASK-INPUTS.md for the current contract.

## Architecture and source map

- `TrivyInstaller/task.json` and `TrivyScan/task.json` declare public Azure task identifiers, GUIDs, inputs, versions and the Node24 handler. Installer resolves a release, verifies its archive, caches and exposes the binary. Scan translates inputs into native CLI arguments and executes the selected command.
- `lib/installer.js` manages download, extraction, cache integrity, platform/architecture selection and exclusive concurrent installation locks; `lib/cli.js` handles CLI argument mapping, output and execution; `lib/ado.js` handles Azure Pipelines logging and runtime integration.
- `tools/prepare.js`, package.json, vss-extension.json and the VSIX verification tooling assemble and validate the extension. Inspect the task entry points and packaging rules to distinguish authored files from generated copies.
- `tests/` contains unit, integration, installer-lock, publication and task contract checks. `tools/check-trivy-contract.js`, documentation and version governance checks protect the native contract. The Validate and Package workflow includes real CLI checks; GitHub Release and manual Marketplace Publishing are independent.
- Review the workflow files, release provenance scripts and isolated TFX tooling under `.github/` as part of the supply chain.

## Deliberate design decisions

- Node.js 24 and minimum Azure agent 4.265.1; preserve task Major @0, GUIDs, publisher, extension ID and public input semantics.
- The CLI reference is authoritative: mechanically map native flags, omit unspecified inputs to preserve native defaults, forward explicit false/zero, and support future native flags through options/arguments. Default command is image; do not impose an implicit severity/scanner filter.
- Keep installer version selection separate from the native scan version flag. Verify official downloads and cached executable integrity; protect concurrent installation and output files from unsafe overwrites. Preserve native exit semantics.
- GitHub Release contains the CI-approved VSIX, with SHA-256 and provenance. Marketplace publication is manual via OIDC, never a rebuild or stored PAT. Preserve English-only authored text and documentation. No unnecessary version bumps for CI-only changes.

## Review priorities

Audit native flag coverage and argument construction, escaping and secret exposure, download trust, archive traversal, concurrent and orphan locks, cache corruption, cross-platform behavior, path collisions, output/exit handling, version governance, packaging reproducibility, CI provenance, error handling, test realism and negative cases. Assess whether tests prove the documented contracts rather than merely asserting implementation strings. Identify simplifications without breaking the public interface.

## How to interpret evidence

Read the current source, task manifests, tests, README.md, AGENTS.md, CONTRIBUTING.md and workflow definitions; this document records intended architecture, not proof of correctness. Verify current versions and commands from those files. Distinguish source evidence from assumptions. Do not claim that static inspection proves a real Azure agent run, live download or Marketplace submission. A manual AI Project Review produces only a Markdown review at docs/ai-reviews/latest.md; it is not an implementation or release gate.
