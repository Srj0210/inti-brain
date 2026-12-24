# Changelog

## v2.0.0 — 2026-12-24
### Added
- `recent_changes(days, only_new_assets, limit)` — reads the Researcher API activity feed and reports, per program, the **net** scope change in the window (assets added / removed / re-tiered), rules-of-engagement updates and status changes. New bounty-tier assets are ranked first.
- `scope_diff(handle, lookback_days)` — asset-level diff of a program's recent scope versions (`GET /programs/{id}/domains/{versionId}`).
- `hack(handle)` opens with a **Recent changes (last 30 days)** section.

### Changed
- `INTI_USERNAME` no longer has a hardcoded default; set it in `.intienv` so `{Username}` in required headers is filled with your handle.

## v1.0.0
- Initial release: programs, scope by bounty tier, rules of engagement, `hack(handle)` briefing, optional disclosed-report pattern KB.
