# Delivery and Milestone Policy

**Project rule:** A commit means code or documentation was delivered. A commit does not, by itself, mean a milestone was earned.

## Delivery record

Use commits to identify reviewable changes and preserve traceability. Each reported commit should state what artifact or change it delivered. Documentation-only commits deliver documentation; code commits deliver code. Commit presence is not acceptance evidence.

## Milestone earned gate

A milestone is earned only when its defined acceptance criteria pass and the evidence is recorded. Evidence may include test results, security-control verification, platform coverage, owner review, and any required release checks. If a required criterion fails, is unverified, or is blocked, report the milestone as **not earned** or **in progress**, even when related commits exist.

## Status reporting format

For each milestone, report these separately:

1. **Delivered:** relevant commit hashes and the changes they contain.
2. **Acceptance:** each criterion and its status/evidence.
3. **Milestone state:** earned, in progress/not earned, or blocked.
4. **Remaining work:** criteria still open and risks that prevent earning the milestone.

Do not use “committed,” “implemented,” or “merged” as a substitute for “accepted” or “earned.” Product-owner approval is recorded separately from engineering evidence where both are required.

## Current application

- **Milestone 1:** Product-owner approved after the documented Windows and SQLite work; its acceptance evidence is preserved in `MILESTONE_1_REPORT.md`.
- **Milestone 2:** Not earned. Commits delivered architecture documents and a protocol foundation, but the worker process, OS isolation, staging, coordinator integration, and required acceptance evidence remain incomplete.
