# Sentinel review

5 records · 1 duplicate merged · 4 items to review

2 high · 1 medium · 1 low

## 1. HIGH · ` Backup restore overdue `

- Location — ` Orders / ops/orders.yml:18 `
- Evidence — ` The last verified restore was 105 days ago. `
- Owner — ` Platform `
- Suggested action — ` Run a restore in the test environment and record the recovery time. `

## 2. HIGH · ` Audit logs expire early `

- Location — ` Payments / policy/logs.yml:42 `
- Evidence — ` Retention is 14 days. The internal policy requires 30. `
- Owner — ` Compliance `
- Suggested action — ` Confirm the retention policy with Compliance and update the setting. `

## 3. MEDIUM · ` Backup restore overdue `

- Location — ` Inventory / ops/inventory.yml:18 `
- Owner — ` Inventory `
- Suggested action — ` Schedule a restore drill and review its outcome. `

## 4. LOW · ` Runbook owner missing `

- Location — ` Support / docs/on-call.md:5 `
- Owner — Unassigned
- Suggested action — ` Assign a named owner and schedule a review. `

Based on supplied findings only. Review suggestions before acting. No changes were made.
