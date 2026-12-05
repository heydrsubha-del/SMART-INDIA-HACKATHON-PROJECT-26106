# Phase 7 integration patch -- manifest

NEW files (unzip over the repository root; none of them replaces an existing project file):
- operator_profiles.py, operator_detection.py, operator_detection_store.py, operator_shared_intel.py, operator_detection_ui.py
- operator_test_support.py, test_operator_profiles.py, test_operator_detection.py, test_operator_shared_intel.py, test_phase7_integration_script.py
- supabase/proposals/20261202_operator_shared_intel.sql, supabase/proposals/20261201204522_operator_shared_intel_phase7_rollback_draft.sql  (revised draft, not applied)
- tools/phase7_integration/ : apply_phase7_integration.py, app_panel.txt.inc, analyzer_block.txt.inc, README_phase7_section.md, REVIEW_phase7_section.md, MANIFEST.md

EXISTING files are NOT shipped. They are edited in place by `python tools/phase7_integration/apply_phase7_integration.py` (all-or-nothing, idempotent, preserves line endings, aborts without writing if a prerequisite module or anchor is missing):
- config.py (offline_mode), geolocate.py + tor_check.py (offline guard), analyzer.py (import + one fail-soft block), app.py (import + one display-only panel),
  test_evidence_integration.py (NEW_KEYS gains "operator_detection"; skipped if absent), README.md and REVIEW.md (sections appended, never replaced).

Target at preparation time: GitHub main e02c2ca471912c488ab1fd9884477f943a48750e (its tree contains the Phase 2-6 and Supabase prerequisites).

Nothing here was tested, executed against a database, deployed, committed or pushed by the author.

## Final correction pass (changes since the previous phase7_hardening.zip)
- operator_shared_intel.py: _withdraw_info() now validates the full reply (types, ranges, consistency with the requested generation) and rejects {} / contradictory / mismatched replies; _send_marker() treats an invalid reply as a failure ("invalid_response") so the marker is retained; unreadable durable state fails closed (_unreadable_result); _gen_ok uses store.valid_generation.
- operator_detection_store.py: tri-state getters (None / value / UNREADABLE) for the withdrawal marker and local-cleanup record; withdrawal_pending() is True when unreadable; valid_generation() is the single generation rule (positive non-bool int <= 2**31 - 1) used by set_consent (invalid generation -> False, nothing recorded), set_consent_generation, marker/cleanup helpers and remove_local_consent_upto.
- operator_detection_ui.py: messages for invalid_response and storage_unreadable (retry stays offered).
- tools/phase7_integration/apply_phase7_integration.py: NEW_KEYS handling is AST-based.
- test_operator_shared_intel.py, test_phase7_integration_script.py: stale assertions fixed (retry result, unverifiable reply), fixture now lists test_phase7_integration_script.py, new regression classes added. No existing test was removed.
- REVIEW_phase7_section.md updated to match. Nothing was run, executed, committed, pushed or deployed.

## Final AST hardening and test-fixture corrections (second pass)
- apply_phase7_integration.py: NEW_KEYS validation now combines the AST (structure, module-wide binding count of every binding form, set-literal requirement) with the token stream (the member must be exactly one ordinary string token); AST/token disagreement (implicit concatenation, escapes, prefixes) aborts without writing.
- test_operator_shared_intel.py: BlockingTransport, the known-then-unknown marker fake and the durable-withdrawal spy now return replies that satisfy the production schema; new classes StrictFakeDoubles. test_phase7_integration_script.py: new class NewKeysTokenAndBindings.
- Production withdrawal validation, markers, tri-state handling, generation bounds, grant/compensation rules were not changed. Nothing was run, executed, committed, pushed or deployed.

## Final AST fail-closed corrections (third pass)
- apply_phase7_integration.py: NEW_KEYS validation aborts (nothing written) on any star import and on detectable dynamic namespace mutation (globals/locals/vars, exec/eval/compile/__import__, setattr/delattr, __dict__, sys.modules, runpy/importlib loaders, attribute writes of .NEW_KEYS). Static inspection only; arbitrary runtime side effects are not claimed to be detected.
- test_phase7_integration_script.py: test_crlf_with_an_exact_member_is_already_applied_and_byte_identical repaired (baseline run first, then CRLF target, snapshot, re-run, identical); new class NewKeysDynamicAmbiguity.
- No production withdrawal/consent code was modified. Nothing was run, executed, committed, pushed or deployed.

## Dynamic namespace bypasses closed (fourth pass)
- apply_phase7_integration.py: the NEW_KEYS validator now also aborts on any import of builtins or from builtins (aliases included), __builtins__ references, and frame namespace access (_getframe, currentframe, f_globals, f_locals, f_back, inspect.stack, __globals__), including through aliased sys/inspect and `from sys import _getframe as gf`.
- test_phase7_integration_script.py: new class NewKeysBuiltinsAndFrames (all five reproduced cases plus aliased forms); all earlier tests unchanged.
- No production code changed. Nothing was run, executed, committed, pushed or deployed.

## Reflective attribute-access bypasses closed (fifth pass)
- apply_phase7_integration.py: new _reflection() check (getattr, getattr_static, attrgetter, methodcaller, __getattribute__/__getattr__, aliases, non-literal names, indirect use, inspect.getmembers) feeding the existing fail-closed _ambiguities() scan.
- test_phase7_integration_script.py: new class NewKeysReflection; earlier tests unchanged.
- No production code changed. Nothing was run, executed, committed, pushed or deployed.

## Final reflection validator corrections (sixth pass)
- apply_phase7_integration.py: the six-pass alias loop is replaced by a fixed-point worklist resolver (_alias_kinds) with conflict detection; the accessor names are now sensitive attribute names (getattr(x, "__getattribute__") etc. abort); imports of getmembers/getmembers_static abort (aliases and chains included).
- test_phase7_integration_script.py: new helper alias_chain() and class NewKeysReflectionFinal; all earlier tests unchanged.
- No production code changed. Nothing was run, executed, committed, pushed or deployed.
