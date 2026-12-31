Synthetic public validation fixture for the opt-in GitHub issue requirements evidence producer. Only mocked api.github.com responses are used; no live source requests or issue mutations.
Expanded fixture set now includes the full evidence-producer, batch, persistence, and source-specific verifier regressions; all API responses are mocked.
Fix test clock fixture: live timestamps remain current; Taskmarket expiry is fixed in the far future.
Final source and regression fixtures synchronized, including redirect rejection and explicit source opt-in.
Added PR #291 safety regression coverage: missing data-class rejection and global, actor-specific country handling. Source modules mirror current main.