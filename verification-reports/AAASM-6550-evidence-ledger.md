# AAASM-6550 evidence ledger

Source SHA `9f67c67f699f5772877e808d7461c596be44f364`; manifest evidence_tree `299de38830b5f1b3a239661c35e7bc98c1a78ee4`, evidence_date `2026-08-06`.
Static check only: NO row is refreshed by this file. A row may be re-dated only after its cited tests are re-run with real results.

Summary: CHANGED_SINCE_TREE=23, GAP_ONLY=54, STATIC_OK_NOT_RERUN=4 (rows=81)

| id | coverage | status | runs_on_main | effective tree (source) | effective date | refs | gaps | changed since effective tree |
|---|---|---|---|---|---|---|---|---|
| S1 | denied_before_execution | STATIC_OK_NOT_RERUN | standing | `a87eefcb1981` (meta) | 2026-08-06 | 2 | 0 | - |
| S2 | denied_before_execution | STATIC_OK_NOT_RERUN | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | - |
| S3 | observed | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| S4 | observed | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| S5 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 1 | aa-integration-tests/tests/e2e_sdk_node.rs |
| S6 | evaluated | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| S7 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| S8 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-integration-tests/tests/e2e_sdk_go.rs |
| S9 | evaluated | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| S10 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| S11 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| S12 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| S13 | evaluated | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| H1 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| H2 | detected | CHANGED_SINCE_TREE | path_gated_with_schedule | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-integration-tests/tests/e2e_ebpf.rs |
| H3 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| H4 | observed | STATIC_OK_NOT_RERUN | path_gated_with_schedule | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | - |
| H5 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 3 | 0 | aa-integration-tests/tests/e2e_tool_sandbox.rs |
| H6 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| H7 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| H8 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| H9 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N1 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 2 | 0 | aa-integration-tests/tests/cli_proxy_remote_bind_refusal.rs, aa-integration-tests/tests/e2e_policy_proxy.rs |
| N2 | denied_before_execution | STATIC_OK_NOT_RERUN | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | - |
| N3 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 2 | 0 | aa-integration-tests/tests/e2e_secret_interception.rs |
| N4 | evaluated | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N5 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N6 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N7 | redacted | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N8 | unsupported | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N9 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N10 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N11 | unsupported | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N12 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| N13 | unmeasured | CHANGED_SINCE_TREE | path_gated_with_schedule | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-integration-tests/tests/e2e_ebpf.rs |
| M1 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 2 | 0 | aa-integration-tests/tests/e2e_mcp_interceptor.rs |
| M2 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| M3 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-proxy/src/intercept/mcp.rs |
| M4 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| M5 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| M6 | evaluated | CHANGED_SINCE_TREE | path_gated_no_backstop | `cee5e45b60d9` (row) | 2026-10-18 | 6 | 0 | aa-integration-tests/tests/e2e_mcp_response_any_method.rs |
| M7 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| M8 | unsupported | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| M9 | redacted | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| M10 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| L1 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 4 | 0 | aa-integration-tests/tests/claude_code_integration_lifecycle.rs, aa-integration-tests/tests/cli_run_claude_governed_launch.rs, aa-integration-tests/tests/cli_run_claude_launch_env.rs, aa-integration-tests/tests/conformance_claude_code.rs |
| L2 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| L3 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| L4 | unsupported | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| L5 | observed | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-api/src/routes/devtools/mod.rs |
| L6 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| L7 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| L8 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| C1 | redacted | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-integration-tests/tests/e2e_secret_interception.rs |
| C2 | redacted | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 3 | - |
| C3 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| C4 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| C5 | unmeasured | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| C6 | detected | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 4 | 0 | aa-security/src/scanner.rs |
| I1 | evaluated | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 3 | 0 | aa-gateway/tests/lifecycle_service_test.rs, aa-integration-tests/tests/e2e_a2a_identity.rs |
| I2 | evaluated | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| I3 | evaluated | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 2 | 0 | aa-integration-tests/tests/e2e_a2a_identity.rs |
| I4 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| I5 | evaluated | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 3 | 0 | aa-integration-tests/tests/e2e_org_isolation.rs |
| I6 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| I7 | evaluated | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| G1 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-integration-tests/tests/e2e_runtime_gateway_deny.rs |
| G2 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| G3 | denied_before_execution | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-proxy/src/config.rs |
| G4 | redacted | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-proxy/src/config.rs |
| G5 | evaluated | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| G6 | degraded | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| G7 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| G8 | evaluated | GAP_ONLY | standing | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| G9 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| G10 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| G11 | unmeasured | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
| P1 | experimental | CHANGED_SINCE_TREE | path_gated_with_schedule | `a87eefcb1981` (meta) | 2026-08-06 | 2 | 0 | aa-integration-tests/tests/e2e_ebpf.rs, aa-integration-tests/tests/e2e_three_layers_together.rs |
| P2 | observed | CHANGED_SINCE_TREE | path_gated_with_schedule | `a87eefcb1981` (meta) | 2026-08-06 | 1 | 0 | aa-integration-tests/tests/e2e_ebpf.rs |
| P3 | unsupported | CHANGED_SINCE_TREE | standing | `a87eefcb1981` (meta) | 2026-08-06 | 2 | 0 | aa-integration-tests/tests/cli_run_claude_governed_launch.rs, aa-integration-tests/tests/conformance_claude_code.rs |
| P4 | unsupported | GAP_ONLY | none | `a87eefcb1981` (meta) | 2026-08-06 | 0 | 1 | - |
