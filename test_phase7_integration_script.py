"""Tests for tools/phase7_integration/apply_phase7_integration.py on SYNTHETIC trees (never the real project files)."""
import ast
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import operator_test_support as S

SCRIPT_DIR = os.path.join("tools", "phase7_integration")
PREREQ = ["attack_dna.py", "campaign_intel.py", "entity_graph.py", "investigation_agent.py", "tracker.py", "contribution_client.py", "shared_intel_client.py"]
NEW_FILES = ["operator_profiles.py", "operator_detection.py", "operator_detection_store.py", "operator_shared_intel.py", "operator_detection_ui.py",
             "operator_test_support.py", "test_operator_profiles.py", "test_operator_detection.py", "test_operator_shared_intel.py",
             "test_phase7_integration_script.py", "supabase/proposals/20261202_operator_shared_intel.sql", "supabase/proposals/20261201204522_operator_shared_intel_phase7_rollback_draft.sql"]
SHA = '            st.caption(f"SHA-256 Cryptographic Evidence Hash: `{sel_hash}`")\n'
FILES = {
    "config.py": "X = 1\n",
    "geolocate.py": "import config as C\n\n\ndef geolocate(ip):\n    # 1. LIVE INTERNET API (ip-api.com)\n    try:\n        url = 1\n    except Exception:\n        pass\n",
    "tor_check.py": "import datetime\n\nimport requests\n\nimport tracker\n\n\ndef maybe_update_tor_list():\n    tracker.init_db()\n    conn = tracker.get_connection()\n"
                    "    c = conn.cursor()\n    _ensure_table(conn)\n\n    attempted_any = False\n    return attempted_any\n",
    "analyzer.py": "import entity_graph                            # Phase 4\n\n\ndef analyze():\n    result = {}\n    try:\n        result['x'] = 1\n    except Exception:\n"
                  "        result[\"entity_graph\"] = None\n    return result\n",
    "app.py": "import entity_graph                        # Phase 4\n\n\ndef render(st, sel_hash, sel_res):\n    if sel_res:\n        pass\n" + SHA,
    "README.md": "# Readme\n",
    "REVIEW.md": "# Review\n",
    "test_evidence_integration.py": 'NEW_KEYS = {"scan_id", "entity_graph"}\n',
}


def snapshot(root):
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f)
            if "__pycache__" in p:
                continue
            st = os.stat(p)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, root)] = (fh.read(), st.st_mtime_ns)
    return out


class ScriptCase(unittest.TestCase):
    def setUp(self):
        src_dir = S.repo_path(SCRIPT_DIR)
        if not os.path.isfile(os.path.join(src_dir, "apply_phase7_integration.py")):
            self.skipTest("requires the integration folder: %s is not present in this tree" % SCRIPT_DIR)
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        shutil.copytree(src_dir, os.path.join(self.root, SCRIPT_DIR), ignore=shutil.ignore_patterns("__pycache__"))
        for f in PREREQ:
            self.write(f, "# stub\n")
        for f in NEW_FILES:
            self.write(f, "# new\n")
        for f, text in FILES.items():
            self.write(f, text)

    def write(self, rel, text, newline=None):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write((text if newline is None else text.replace("\n", newline)).encode("utf-8"))

    def read(self, rel):
        with open(os.path.join(self.root, rel), "rb") as fh:
            return fh.read().decode("utf-8")

    def run_script(self):
        r = subprocess.run([sys.executable, os.path.join(self.root, SCRIPT_DIR, "apply_phase7_integration.py"), self.root],
                           capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout + r.stderr

    def assert_no_write_abort(self, code_expected, needle):
        before = snapshot(self.root)
        code, out = self.run_script()
        self.assertEqual(code, code_expected, out)
        self.assertIn(needle, out)
        self.assertIn("nothing written", out.lower())
        self.assertEqual(snapshot(self.root), before)              # bytes AND mtimes: not a single file was touched


class Abort(ScriptCase):
    def test_missing_prerequisite_aborts_without_writing(self):
        os.remove(os.path.join(self.root, "attack_dna.py"))
        self.assert_no_write_abort(2, "attack_dna.py")

    def test_every_prerequisite_is_enforced(self):
        for f in PREREQ + ["config.py", "geolocate.py", "tor_check.py", "analyzer.py", "app.py"]:
            self.tearDown_ = None
            path = os.path.join(self.root, f)
            saved = open(path, "rb").read()
            os.remove(path)
            code, out = self.run_script()
            self.assertEqual(code, 2, f)
            self.assertIn(f, out)
            open(path, "wb").write(saved)

    def test_missing_new_files_abort(self):
        os.remove(os.path.join(self.root, "operator_profiles.py"))
        self.assert_no_write_abort(2, "operator_profiles.py")

    def test_missing_anchor_aborts_without_writing_anything(self):
        self.write("analyzer.py", FILES["analyzer.py"].replace('        result["entity_graph"] = None\n    return result\n', "    return result\n"))
        self.assert_no_write_abort(3, "analyzer.py result anchor")

    def test_ambiguous_anchor_aborts_without_writing_anything(self):
        self.write("app.py", FILES["app.py"] + SHA)
        self.assert_no_write_abort(3, "found 2 times")

    def test_ambiguous_import_anchor_aborts(self):
        self.write("analyzer.py", FILES["analyzer.py"] + "import entity_graph  # again\n")
        self.assert_no_write_abort(3, "analyzer.py import anchor")

    def test_missing_geolocate_anchor_aborts(self):
        self.write("geolocate.py", "def geolocate(ip):\n    return None\n")
        self.assert_no_write_abort(3, "geolocate.py live-API anchor")

    def test_missing_target_file_that_is_not_optional_aborts(self):
        os.remove(os.path.join(self.root, "README.md"))
        self.assert_no_write_abort(3, "README.md")


class Apply(ScriptCase):
    def test_successful_apply_edits_every_target(self):
        code, out = self.run_script()
        self.assertEqual(code, 0, out)
        self.assertIn("def offline_mode", self.read("config.py"))
        self.assertIn("C.offline_mode()", self.read("geolocate.py"))
        tor = self.read("tor_check.py")
        self.assertIn("import config as C", tor)
        self.assertIn("if C.offline_mode():", tor)
        self.assertLess(tor.index("if C.offline_mode():"), tor.index("tracker.init_db()"))
        an = self.read("analyzer.py")
        self.assertIn("import operator_detection ", an)
        self.assertIn('result["operator_detection"] = operator_detection.detect(result)', an)
        self.assertLess(an.index('result["operator_detection"]'), an.rindex("return result"))
        app = self.read("app.py")
        self.assertIn("import operator_detection_ui", app)
        self.assertIn("operator_detection_ui.render(", app)
        self.assertLess(app.index("operator_detection_ui.render("), app.index("SHA-256 Cryptographic Evidence Hash"))
        self.assertIn('"operator_detection"', self.read("test_evidence_integration.py"))
        self.assertIn("## Phase 7: Common Operator Detection", self.read("README.md"))
        self.assertIn("Phase 7: Common Operator Detection -- integrated state", self.read("REVIEW.md"))
        self.assertTrue(self.read("README.md").startswith("# Readme\n"))             # appended, never replaced

    def test_repeat_apply_changes_nothing(self):
        self.assertEqual(self.run_script()[0], 0)
        before = snapshot(self.root)
        code, out = self.run_script()
        self.assertEqual(code, 0, out)
        self.assertNotIn("applied", out)
        self.assertEqual(snapshot(self.root), before)

    def test_line_endings_are_preserved(self):
        for f in ("analyzer.py", "app.py", "config.py"):
            self.write(f, FILES[f], newline="\r\n")
        self.write("test_evidence_integration.py", FILES["test_evidence_integration.py"], newline="\r\n")
        self.assertEqual(self.run_script()[0], 0)
        for f in ("analyzer.py", "app.py", "config.py", "test_evidence_integration.py"):
            text = self.read(f)
            self.assertIn("\r\n", text, f)
            self.assertNotRegex(text, r"(?<!\r)\n", f)                              # no bare LF mixed in
        for f in ("geolocate.py", "tor_check.py"):                                   # LF files stay LF
            self.assertNotIn("\r", self.read(f), f)

    def test_optional_evidence_test_file_may_be_absent(self):
        os.remove(os.path.join(self.root, "test_evidence_integration.py"))
        code, out = self.run_script()
        self.assertEqual(code, 0, out)
        self.assertIn("skipped", out)


class NewKeys(ScriptCase):
    def run_with(self, text, newline=None):
        self.write("test_evidence_integration.py", text, newline=newline)
        return self.run_script()

    def test_name_in_a_comment_or_a_longer_member_is_not_treated_as_applied(self):
        code, out = self.run_with('# operator_detection is wired elsewhere "operator_detection"\nNEW_KEYS = {"scan_id", "operator_detection_extra"}\n')
        self.assertEqual(code, 0, out)
        text = self.read("test_evidence_integration.py")
        self.assertIn('"operator_detection_extra", "operator_detection"}', text)
        self.assertIn("test_evidence_integration.py", [ln.split()[0] for ln in out.splitlines() if ln.strip()])

    def test_exact_member_is_already_applied_and_untouched(self):
        original = 'NEW_KEYS = {"scan_id", "operator_detection"}\n'
        code, out = self.run_with(original)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.read("test_evidence_integration.py"), original)
        line = [ln for ln in out.splitlines() if ln.startswith("test_evidence_integration.py")][0]
        self.assertTrue(line.rstrip().endswith("already"), line)

    def test_single_quoted_and_multiline_declarations(self):
        code, out = self.run_with("NEW_KEYS = {\n    'scan_id',\n    'entity_graph',\n}\n")
        self.assertEqual(code, 0, out)
        self.assertIn('"operator_detection"', self.read("test_evidence_integration.py"))
        self.assertEqual(self.run_script()[0], 0)
        self.assertEqual(self.read("test_evidence_integration.py").count("operator_detection"), 1)

    def test_missing_or_duplicate_declaration_aborts_without_writing(self):
        for text in ("X = 1\n", 'NEW_KEYS = {"a"}\nNEW_KEYS = {"b"}\n', "NEW_KEYS = set()\n"):
            self.write("test_evidence_integration.py", text)
            self.assert_no_write_abort(3, "NEW_KEYS declaration found")

    def test_added_member_is_inside_the_declaration(self):
        self.run_with('NEW_KEYS = {"a", "b"}  # keys\nOTHER = {"operator_detection"}\n')
        text = self.read("test_evidence_integration.py")
        self.assertIn('NEW_KEYS = {"a", "b", "operator_detection"}  # keys', text)
        self.assertEqual(text.count('"operator_detection"'), 2)



def new_keys_members(text):
    """The members of the one module-level NEW_KEYS set literal, via the AST: [(kind, value)] with kind str|bytes|fstring|other."""
    for node in ast.parse(text).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(x, ast.Name) and x.id == "NEW_KEYS" for x in targets):
                out = []
                for e in node.value.elts:
                    if isinstance(e, ast.Constant) and isinstance(e.value, str):
                        out.append(("str", e.value))
                    elif isinstance(e, ast.Constant) and isinstance(e.value, bytes):
                        out.append(("bytes", e.value))
                    elif isinstance(e, ast.JoinedStr):
                        out.append(("fstring", None))
                    else:
                        out.append(("other", None))
                return out
    return None


class NewKeysAst(ScriptCase):
    """The NEW_KEYS check is AST-based: exactly one intended assignment, and only a plain str constant "operator_detection" counts."""

    def run_with(self, text):
        self.write("test_evidence_integration.py", text)
        return self.run_script()

    def entry(self, out):
        return [ln for ln in out.splitlines() if ln.startswith("test_evidence_integration.py")][0]

    def assert_applied_once(self, text):
        code, out = self.run_with(text)
        self.assertEqual(code, 0, out)
        self.assertTrue(self.entry(out).rstrip().endswith("applied"), self.entry(out))      # NOT mistaken for 'already applied'
        got = self.read("test_evidence_integration.py")
        self.assertEqual(sum(1 for k, v in new_keys_members(got) if (k, v) == ("str", "operator_detection")), 1, got)
        return got

    def assert_aborts(self, text):
        self.write("test_evidence_integration.py", text)
        self.assert_no_write_abort(3, "NEW_KEYS declaration found")

    def test_comment_is_not_a_member(self):
        got = self.assert_applied_once('NEW_KEYS = {"scan_id"}  # "operator_detection" is wired elsewhere\n')
        self.assertTrue(got.startswith('NEW_KEYS = {"scan_id", "operator_detection"}'))

    def test_fstring_is_not_a_member(self):
        got = self.assert_applied_once('NEW_KEYS = {"scan_id", f"operator_detection"}\n')
        self.assertIn(("fstring", None), new_keys_members(got))                              # the f-string was left alone, not counted

    def test_bytes_literal_is_not_a_member(self):
        got = self.assert_applied_once('NEW_KEYS = {"scan_id", b"operator_detection"}\n')
        self.assertIn(("bytes", b"operator_detection"), new_keys_members(got))

    def test_concatenated_or_computed_member_is_not_a_member(self):
        self.assert_applied_once('NEW_KEYS = {"scan_id", "operator_" "detection_x", "operator_" + "detection"}\n')

    def test_unrelated_declaration_with_the_name_is_not_applied_state(self):
        got = self.assert_applied_once('OTHER_KEYS = {"operator_detection"}\nNEW_KEYS = {"scan_id"}\n')
        self.assertIn('OTHER_KEYS = {"operator_detection"}\n', got)                          # the unrelated set is untouched

    def test_occurrence_elsewhere_in_the_file_is_not_applied_state(self):
        self.assert_applied_once('"""NEW_KEYS = {"operator_detection"} (docs)"""\nNEW_KEYS = {"scan_id"}\nNAME = "operator_detection"\n'
                                 'assert "operator_detection" not in ()\n')

    def test_commented_out_duplicate_declaration_is_ignored(self):
        got = self.assert_applied_once('# NEW_KEYS = {"old"}\nNEW_KEYS = {"scan_id"}\n')
        self.assertTrue(got.startswith('# NEW_KEYS = {"old"}\n'))

    def test_declaration_text_inside_a_string_is_ignored(self):
        got = self.assert_applied_once('DOC = """\nNEW_KEYS = {"x"}\n"""\nNEW_KEYS = {"scan_id", "b"}\n')
        self.assertIn('NEW_KEYS = {"x"}\n', got)

    def test_exact_str_member_is_already_applied_even_with_other_noise(self):
        text = 'NEW_KEYS = {"scan_id", f"operator_detection", "operator_detection"}  # keys\n'
        code, out = self.run_with(text)
        self.assertEqual(code, 0, out)
        self.assertTrue(self.entry(out).rstrip().endswith("already"), self.entry(out))
        self.assertEqual(self.read("test_evidence_integration.py"), text)

    def test_annotated_multiline_and_trailing_comma_declarations(self):
        got = self.assert_applied_once('NEW_KEYS: set = {\n    "scan_id",  # first\n    "entity_graph",  # second\n}\n')
        self.assertIn('"entity_graph", "operator_detection"  # second', got)

    def test_non_ascii_members_do_not_shift_the_edit_position(self):
        got = self.assert_applied_once('NEW_KEYS = {"s\u00e9cur\u00e9", "\u65e5\u672c"}  # \u00e9\n')
        self.assertIn('"\u65e5\u672c", "operator_detection"}  # \u00e9', got)

    def test_wrong_shapes_abort_without_writing(self):
        for text in ('NEW_KEYS = ["scan_id"]\n', 'NEW_KEYS = ("scan_id",)\n', "NEW_KEYS = set()\n", "NEW_KEYS = {}\n", "NEW_KEYS = {k for k in ()}\n",
                     'NEW_KEYS = build()\n', 'NEW_KEYS = OTHER = {"a"}\n'):
            self.assert_aborts(text)

    def test_missing_duplicate_or_nested_declarations_abort_without_writing(self):
        for text in ("X = 1\n", 'NEW_KEYS = {"a"}\nNEW_KEYS = {"b"}\n', 'NEW_KEYS = {"a"}\nNEW_KEYS |= {"b"}\n', 'def f():\n    NEW_KEYS = {"a"}\n',
                     'class C:\n    NEW_KEYS = {"a"}\n', 'for NEW_KEYS in ({"a"},):\n    pass\n', '# NEW_KEYS = {"a"}\n', 'S = "NEW_KEYS = {}"\n'):
            self.assert_aborts(text)

    def test_unparseable_file_aborts_without_writing(self):
        self.assert_aborts('NEW_KEYS = {"a"\n')

    def test_crlf_declaration_keeps_its_line_endings(self):
        self.write("test_evidence_integration.py", 'NEW_KEYS = {\n    "a",\n    "b",\n}\n', newline="\r\n")
        self.assertEqual(self.run_script()[0], 0)
        text = self.read("test_evidence_integration.py")
        self.assertNotRegex(text, r"(?<!\r)\n")
        self.assertIn('"b", "operator_detection"', text)


class AnchorsAndIdempotence(ScriptCase):
    """Apply is idempotent and aborts WITHOUT any write when an anchor is missing or ambiguous."""

    def test_every_missing_anchor_aborts_without_a_single_write(self):
        cases = {
            "geolocate.py": "def geolocate(ip):\n    return None\n",
            "tor_check.py": "import datetime\n\nimport requests\n\nimport tracker\n\n\ndef maybe_update_tor_list():\n    return False\n",
            "analyzer.py": "def analyze():\n    return {}\n",
            "app.py": "def render(st):\n    pass\n",
        }
        for rel, text in cases.items():
            self.write(rel, text)
            before = snapshot(self.root)
            code, out = self.run_script()
            self.assertEqual(code, 3, (rel, out))
            self.assertIn("nothing written", out.lower(), rel)
            self.assertEqual(snapshot(self.root), before, rel)
            self.write(rel, FILES[rel])

    def test_every_ambiguous_anchor_aborts_without_a_single_write(self):
        cases = {
            "geolocate.py": FILES["geolocate.py"] + FILES["geolocate.py"].split("\n\n\n", 1)[1],
            "tor_check.py": FILES["tor_check.py"] + "    tracker.init_db()\n    conn = tracker.get_connection()\n    c = conn.cursor()\n    _ensure_table(conn)\n\n    attempted_any = False\n",
            "analyzer.py": FILES["analyzer.py"] + '        result["entity_graph"] = None\n    return result\n',
            "app.py": FILES["app.py"] + SHA,
        }
        for rel, text in cases.items():
            self.write(rel, text)
            before = snapshot(self.root)
            code, out = self.run_script()
            self.assertEqual(code, 3, (rel, out))
            self.assertIn("found 2 times", out, rel)
            self.assertEqual(snapshot(self.root), before, rel)
            self.write(rel, FILES[rel])

    def test_a_failure_in_the_last_edited_file_leaves_earlier_files_untouched(self):
        self.write("REVIEW.md", "# Review\n")
        self.write("test_evidence_integration.py", "X = 1\n")                                  # fails AFTER config/geolocate/tor/analyzer/app were planned
        self.assert_no_write_abort(3, "NEW_KEYS declaration found")

    def test_apply_is_idempotent_for_lf_and_crlf_trees(self):
        for newline in (None, "\r\n"):
            for f in ("analyzer.py", "app.py", "config.py", "test_evidence_integration.py", "README.md", "REVIEW.md"):
                self.write(f, FILES[f], newline=newline)
            self.assertEqual(self.run_script()[0], 0)
            once = snapshot(self.root)
            code, out = self.run_script()
            self.assertEqual(code, 0, out)
            self.assertNotIn("applied", out)
            self.assertEqual(snapshot(self.root), once)                                        # bytes and mtimes: nothing touched the second time
            self.assertEqual(self.read("README.md").count("## Phase 7: Common Operator Detection"), 1)         # sections appended once, not duplicated
            self.assertEqual(self.read("REVIEW.md").count("Phase 7: Common Operator Detection -- integrated state"), 1)

    def test_the_fixture_lists_this_test_module_as_a_new_file(self):
        self.assertIn("test_phase7_integration_script.py", NEW_FILES)
        self.assertTrue(os.path.exists(os.path.join(self.root, "test_phase7_integration_script.py")))
        os.remove(os.path.join(self.root, "test_phase7_integration_script.py"))
        self.assert_no_write_abort(2, "test_phase7_integration_script.py")


class NewKeysTokenAndBindings(ScriptCase):
    """Structural NEW_KEYS validation: AST for structure, tokens for the exact spelling; every binding form counts; ambiguity aborts."""
    run_with, entry, assert_applied_once, assert_aborts = (NewKeysAst.run_with, NewKeysAst.entry, NewKeysAst.assert_applied_once, NewKeysAst.assert_aborts)

    def assert_unchanged_already(self, text):
        code, out = self.run_with(text)
        self.assertEqual(code, 0, out)
        self.assertTrue(self.entry(out).rstrip().endswith("already"), self.entry(out))
        self.assertEqual(self.read("test_evidence_integration.py"), text)

    # 1. implicit concatenation and every other non-plain spelling whose VALUE is "operator_detection"
    def test_adjacent_literal_concatenation_inside_the_set_aborts(self):
        for text in ('NEW_KEYS = {"scan_id", "operator_" "detection"}\n', "NEW_KEYS = {'operator_' 'detection'}\n",
                     'NEW_KEYS = {"scan_id", ("operator_"\n    "detection")}\n', 'NEW_KEYS = {"scan_id", ("operator_"  # first half\n    "detection")}\n',
                     'NEW_KEYS = {"operator_" \'detection\', "b"}\n', 'NEW_KEYS = {"operator_detection" "", "b"}\n'):
            self.assert_aborts(text)

    def test_other_non_plain_spellings_with_the_same_value_abort(self):
        for text in ('NEW_KEYS = {"operator\\x5fdetection"}\n', 'NEW_KEYS = {"""operator_detection""", "b"}\n', 'NEW_KEYS = {r"operator_detection"}\n',
                     'NEW_KEYS = {u"operator_detection"}\n', 'NEW_KEYS = {"operator_\\\ndetection"}\n'):
            self.assert_aborts(text)

    def test_f_string_bytes_and_computed_forms_are_never_counted_as_the_member(self):
        for text in ('NEW_KEYS = {"a", f"operator_detection"}\n', 'NEW_KEYS = {"a", b"operator_detection"}\n', 'NEW_KEYS = {"a", "operator_" + "detection"}\n',
                     'NEW_KEYS = {"a", "".join(["operator_", "detection"])}\n', 'NEW_KEYS = {"a", MEMBER}\n', 'NEW_KEYS = {"a", *("operator_detection",)}\n'):
            self.assert_applied_once(text)

    # 2-4. conflicting bindings of the name anywhere in the module
    def test_function_class_and_async_definitions_named_new_keys_abort(self):
        for text in ('NEW_KEYS = {"a"}\ndef NEW_KEYS():\n    pass\n', 'def NEW_KEYS():\n    pass\nNEW_KEYS = {"a"}\n', 'NEW_KEYS = {"a"}\nasync def NEW_KEYS():\n    pass\n',
                     'NEW_KEYS = {"a"}\nclass NEW_KEYS:\n    pass\n', 'NEW_KEYS = {"a"}\nclass C:\n    def NEW_KEYS(self):\n        pass\n'):
            self.assert_aborts(text)

    def test_exception_handler_binding_named_new_keys_aborts(self):
        for text in ('NEW_KEYS = {"a"}\ntry:\n    pass\nexcept Exception as NEW_KEYS:\n    pass\n',
                     'NEW_KEYS = {"a"}\ndef f():\n    try:\n        pass\n    except (OSError, ValueError) as NEW_KEYS:\n        pass\n'):
            self.assert_aborts(text)

    def test_import_alias_binding_named_new_keys_aborts(self):
        for text in ('import os as NEW_KEYS\nNEW_KEYS = {"a"}\n', 'NEW_KEYS = {"a"}\nfrom os import path as NEW_KEYS\n', 'NEW_KEYS = {"a"}\nfrom m import NEW_KEYS\n',
                     'NEW_KEYS = {"a"}\nimport NEW_KEYS.sub\n', 'NEW_KEYS = {"a"}\nimport NEW_KEYS\n'):
            self.assert_aborts(text)

    def test_unrelated_imports_do_not_count(self):
        self.assert_applied_once('import os\nimport os.path as osp\nfrom sys import path as sys_path\nNEW_KEYS = {"a"}\n')

    def test_other_binding_forms_abort(self):
        for text in ('NEW_KEYS = {"a"}\nfor NEW_KEYS in ():\n    pass\n', 'NEW_KEYS = {"a"}\nwith open("x") as NEW_KEYS:\n    pass\n', 'NEW_KEYS = {"a"}\n(NEW_KEYS := 1)\n',
                     'NEW_KEYS = {"a"}\ndef f(NEW_KEYS):\n    pass\n', 'NEW_KEYS = {"a"}\ndef f():\n    global NEW_KEYS\n', 'NEW_KEYS = {"a"}\nx = [1 for NEW_KEYS in ()]\n',
                     'NEW_KEYS = {"a"}\ndel NEW_KEYS\n', 'NEW_KEYS = {"a"}\nNEW_KEYS += {"b"}\n', 'NEW_KEYS = {"a"}\nNEW_KEYS: set = {"b"}\n',
                     'NEW_KEYS = {"a"}\nlambda NEW_KEYS: 1\n', 'NEW_KEYS = {"a"}\nNEW_KEYS, other = {"b"}, 1\n'):
            self.assert_aborts(text)

    @unittest.skipUnless(__import__("sys").version_info >= (3, 10), "match statements need Python 3.10+")
    def test_match_capture_named_new_keys_aborts(self):
        self.assert_aborts('NEW_KEYS = {"a"}\nmatch 1:\n    case NEW_KEYS:\n        pass\n')

    # 5. duplicates and wrong placement
    def test_duplicate_module_level_declarations_abort(self):
        for text in ('NEW_KEYS = {"a"}\nNEW_KEYS = {"b"}\n', 'NEW_KEYS = {"a"}\nNEW_KEYS: set = {"b"}\n', 'NEW_KEYS = {"operator_detection"}\nNEW_KEYS = {"operator_detection"}\n',
                     'if True:\n    NEW_KEYS = {"a"}\nelse:\n    NEW_KEYS = {"b"}\n', 'NEW_KEYS = {"a"}\nif x:\n    NEW_KEYS = {"b"}\n'):
            self.assert_aborts(text)

    def test_only_a_module_level_non_empty_set_literal_is_accepted(self):
        for text in ('NEW_KEYS = ["a"]\n', 'NEW_KEYS = {"a": 1}\n', "NEW_KEYS = set()\n", 'NEW_KEYS = frozenset({"a"})\n', 'NEW_KEYS = {"a"} | {"b"}\n',
                     'if True:\n    NEW_KEYS = {"a"}\n', 'def f():\n    NEW_KEYS = {"a"}\n', 'NEW_KEYS: set\n', 'NEW_KEYS = OTHER = {"a"}\n'):
            self.assert_aborts(text)

    # 6. ambiguous AST/token combinations never modify anything
    def test_ambiguous_ast_token_combinations_abort_without_modifying_files(self):
        for text in ('NEW_KEYS = {"operator_detection", "operator_" "detection"}\n',            # a plain member AND an ambiguous one: not 'already'
                     'NEW_KEYS = {"operator_" "detection", "operator_detection"}\n',
                     'NEW_KEYS = {"a", "operator\\x5fdetection"}  # NEW_KEYS\n', 'NEW_KEYS = {"operator_" "detection"}\ndef NEW_KEYS(): pass\n'):
            self.write("test_evidence_integration.py", text)
            self.assert_no_write_abort(3, "NEW_KEYS declaration found")

    def test_an_abort_leaves_every_other_target_file_untouched_too(self):
        self.write("test_evidence_integration.py", 'NEW_KEYS = {"operator_" "detection"}\n')
        before = snapshot(self.root)
        code, out = self.run_script()
        self.assertEqual(code, 3, out)
        self.assertEqual(snapshot(self.root), before)
        self.assertNotIn("operator_detection", self.read("config.py") + self.read("analyzer.py") + self.read("app.py"))

    # 7. valid ordinary literals stay accepted
    def test_valid_ordinary_string_literal_is_accepted_as_already_applied(self):
        for text in ('NEW_KEYS = {"scan_id", "operator_detection"}\n', "NEW_KEYS = {'scan_id', 'operator_detection'}\n", 'NEW_KEYS = {("operator_detection"), "b"}\n',
                     'NEW_KEYS = {\n    "scan_id",\n    "operator_detection",  # wired\n}\n', 'NEW_KEYS: set = {"operator_detection"}\n'):
            self.assert_unchanged_already(text)

    def test_valid_ordinary_literal_is_added_exactly_once_and_then_stable(self):
        got = self.assert_applied_once('NEW_KEYS = {"scan_id", "entity_graph"}\n')
        self.assertEqual(got, 'NEW_KEYS = {"scan_id", "entity_graph", "operator_detection"}\n')
        before = snapshot(self.root)
        self.assertEqual(self.run_script()[0], 0)
        self.assertEqual(snapshot(self.root), before)

    # 8. CRLF and non-ASCII sources
    def test_crlf_and_non_ascii_sources_are_supported(self):
        src = 'LABEL = "s\u00e9cur\u00e9 \u65e5\u672c"  # \u00e9\nNEW_KEYS = {\n    "caf\u00e9",  # \u00e9\u00e9\n    "\u65e5\u672c",\n}\n'
        self.write("test_evidence_integration.py", src, newline="\r\n")
        self.assertEqual(self.run_script()[0], 0)
        text = self.read("test_evidence_integration.py")
        self.assertNotRegex(text, r"(?<!\r)\n")
        self.assertIn('"\u65e5\u672c", "operator_detection"\r\n}', text)
        self.assertIn('LABEL = "s\u00e9cur\u00e9 \u65e5\u672c"  # \u00e9\r\n', text)
        self.assertEqual(text.count("operator_detection"), 1)
        before = snapshot(self.root)
        self.assertEqual(self.run_script()[0], 0)
        self.assertEqual(snapshot(self.root), before)

    def test_non_ascii_text_on_the_same_line_before_the_set_does_not_shift_the_edit(self):
        got = self.assert_applied_once('X = "\u00e9\u00e9\u65e5"; NEW_KEYS = {"\u00e9", "\u65e5"}  # \u00e9\n')
        self.assertIn('{"\u00e9", "\u65e5", "operator_detection"}  # \u00e9', got)

    def test_crlf_with_an_exact_member_is_already_applied_and_byte_identical(self):
        self.assertEqual(self.run_script()[0], 0)                      # 1. baseline: the other targets are legitimately edited here
        self.write("test_evidence_integration.py", 'NEW_KEYS = {\n    "a",\n    "operator_detection",\n}\n', newline="\r\n")   # 2. CRLF target
        before = snapshot(self.root)                                   # 3. snapshot of the WHOLE synthetic repository
        code, out = self.run_script()                                  # 4. integrate again
        self.assertEqual(code, 0, out)
        self.assertEqual(snapshot(self.root), before)                  # 5. every byte and mtime unchanged

    def test_crlf_ambiguous_concatenation_still_aborts_untouched(self):
        self.write("test_evidence_integration.py", 'NEW_KEYS = {\n    "operator_"\n    "detection",\n}\n', newline="\r\n")
        self.assert_no_write_abort(3, "NEW_KEYS declaration found")


class NewKeysDynamicAmbiguity(ScriptCase):
    """Fail closed: star imports and detectable dynamic namespace mutation make the NEW_KEYS declaration ambiguous; nothing is written."""
    run_with, entry, assert_applied_once, assert_aborts = (NewKeysAst.run_with, NewKeysAst.entry, NewKeysAst.assert_applied_once, NewKeysAst.assert_aborts)
    D = 'NEW_KEYS = {"scan_id"}\n'

    def test_star_imports_abort(self):
        for text in ('from package import *\n' + self.D, self.D + 'from . import *\n', 'from .pkg.mod import *\n' + self.D, self.D + 'from os.path import *\n',
                     'from package import *\nNEW_KEYS = {"scan_id", "operator_detection"}\n'):          # even when the member is already present
            self.assert_aborts(text)

    def test_globals_assignment_and_deletion_abort(self):
        for text in ('globals()["NEW_KEYS"] = {"unexpected"}\n', 'del globals()["NEW_KEYS"]\n', 'globals().update(NEW_KEYS={"x"})\n', 'globals().pop("NEW_KEYS")\n',
                     'globals().setdefault("NEW_KEYS", {"x"})\n', 'g = globals\ng()["NEW_KEYS"] = 1\n', 'def f():\n    globals()["NEW_KEYS"] = 1\n'):
            self.assert_aborts(self.D + text)

    def test_locals_and_vars_namespace_mutation_abort(self):
        for text in ('locals()["NEW_KEYS"] = {"x"}\n', 'del locals()["NEW_KEYS"]\n', 'vars()["NEW_KEYS"] = {"x"}\n', 'del vars()["NEW_KEYS"]\n',
                     'import sys\nvars(sys.modules[__name__])["NEW_KEYS"] = 1\n', 'v = vars\n'):
            self.assert_aborts(self.D + text)

    def test_exec_eval_and_other_dynamic_code_abort(self):
        for text in ('exec("NEW_KEYS = {1}")\n', 'eval("1")\n', 'compile("NEW_KEYS = 1", "x", "exec")\n', '__import__("os")\n',
                     'import runpy\nrunpy.run_path("x.py")\n', 'import importlib\nimportlib.import_module("x")\n', 'e = exec\n',
                     'import importlib.util\nspec = 1\nspec.loader.exec_module(m)\n'):
            self.assert_aborts(self.D + text)

    def test_module_dict_mutation_aborts(self):
        for text in ('import sys\nsys.modules[__name__].__dict__["NEW_KEYS"] = 1\n', 'import sys\nsys.modules[__name__].__dict__.update(NEW_KEYS=1)\n',
                     'mod.__dict__.pop("NEW_KEYS")\n', 'import sys\nm = sys.modules[__name__]\nm.NEW_KEYS = {"x"}\n', 'del mod.NEW_KEYS\n'):
            self.assert_aborts(self.D + text)

    def test_setattr_and_delattr_abort(self):
        for text in ('import sys\nsetattr(sys.modules[__name__], "NEW_KEYS", {"x"})\n', 'delattr(mod, "NEW_KEYS")\n', 'mod.__setattr__("NEW_KEYS", 1)\n',
                     'mod.__delattr__("NEW_KEYS")\n', 'f = setattr\n'):
            self.assert_aborts(self.D + text)

    def test_ambiguity_is_reported_and_names_the_construct(self):
        self.write("test_evidence_integration.py", 'from package import *\n' + self.D)
        code, out = self.run_script()
        self.assertEqual(code, 3, out)
        self.assertIn("star import", out)
        self.write("test_evidence_integration.py", self.D + 'globals()["NEW_KEYS"] = {"x"}\n')
        code, out = self.run_script()
        self.assertEqual(code, 3, out)
        self.assertIn("globals()", out)

    def test_dynamic_constructs_before_any_declaration_also_abort(self):
        for text in ('exec("NEW_KEYS = {1}")\n' + self.D, 'globals()["NEW_KEYS"] = 1\n', 'from package import *\n'):
            self.assert_aborts(text)

    def test_ordinary_imports_and_valid_declarations_remain_accepted(self):
        text = ('import os\nimport os.path as osp\nfrom os import path\nfrom collections import OrderedDict as OD\nfrom . import sibling\n'
                'from .pkg import helper as h\nNEW_KEYS = {"scan_id"}\nx = getattr(os, "sep")\nhas = hasattr(os, "sep")\nd = dict(a=1)\nprint(sorted(d))\n')
        got = self.assert_applied_once(text)
        self.assertIn('NEW_KEYS = {"scan_id", "operator_detection"}\n', got)
        self.assertEqual(got.count("getattr(os"), 1)

    def test_existing_valid_declaration_with_ordinary_imports_is_already_applied(self):
        text = 'import os\nfrom os import path\nNEW_KEYS = {"scan_id", "operator_detection"}\n'
        self.write("test_evidence_integration.py", text)
        code, out = self.run_script()
        self.assertEqual(code, 0, out)
        self.assertTrue(self.entry(out).rstrip().endswith("already"), self.entry(out))
        self.assertEqual(self.read("test_evidence_integration.py"), text)

    def test_ambiguous_cases_leave_every_target_file_untouched(self):
        self.write("test_evidence_integration.py", 'from package import *\n' + self.D)
        before = snapshot(self.root)
        self.assertEqual(self.run_script()[0], 3)
        self.assertEqual(snapshot(self.root), before)
        self.assertNotIn("operator_detection", self.read("analyzer.py") + self.read("app.py") + self.read("config.py"))


class NewKeysBuiltinsAndFrames(ScriptCase):
    """Fail closed on namespace access through the builtins module, __builtins__ and frame objects (including aliased forms)."""
    run_with, entry, assert_applied_once, assert_aborts = (NewKeysAst.run_with, NewKeysAst.entry, NewKeysAst.assert_applied_once, NewKeysAst.assert_aborts)
    D = 'NEW_KEYS = {"scan_id"}\n'

    def abort_all(self, texts, prefix=None):
        for text in texts:
            self.assert_aborts((self.D if prefix is None else prefix) + text)

    def test_reproduced_1_builtins_module_exec(self):
        self.abort_all(['import builtins\nbuiltins.exec("NEW_KEYS = {}")\n', 'import builtins as b\nb.exec("NEW_KEYS = {}")\n',
                        'import builtins as b, os\nb.exec("NEW_KEYS = {}")\n', 'import builtins\ngetattr(builtins, "exec")("NEW_KEYS = {}")\n'])

    def test_reproduced_2_names_imported_from_builtins(self):
        self.abort_all(['from builtins import exec as run\nrun("NEW_KEYS = {}")\n', 'from builtins import exec\nexec("NEW_KEYS = {}")\n',
                        'from builtins import globals as g\ng()["NEW_KEYS"] = {}\n', 'from builtins import len\n',       # anything from builtins, even harmless names
                        'from builtins import (eval as e, compile as c)\n'])

    def test_reproduced_3_builtins_globals_and_the_other_dangerous_functions(self):
        self.abort_all(['import builtins\nbuiltins.globals()["NEW_KEYS"] = {}\n', 'import builtins as b\nb.globals()["NEW_KEYS"] = {}\n'])
        for fn in ("globals", "locals", "vars", "exec", "eval", "compile", "setattr", "delattr"):
            self.abort_all(['import builtins\nbuiltins.%s\n' % fn, 'import builtins as bi\nx = bi.%s\n' % fn, 'from builtins import %s as alias\n' % fn])

    def test_reproduced_4_frame_namespace_access(self):
        self.abort_all(['import sys\nsys._getframe().f_globals["NEW_KEYS"] = {}\n', 'import sys as s\ns._getframe(0).f_locals["NEW_KEYS"] = {}\n',
                        'from sys import _getframe as gf\ngf().f_globals["NEW_KEYS"] = {}\n', 'import sys\nf = sys._getframe\n',
                        'import inspect\ninspect.currentframe().f_back.f_globals["NEW_KEYS"] = {}\n', 'from inspect import currentframe as cf\ncf()\n',
                        'import inspect\ninspect.stack()[1].frame.f_globals\n', 'def g():\n    yield\nx = g().gi_frame.f_globals\n',
                        'def h():\n    pass\nh.__globals__["NEW_KEYS"] = {}\n', 'import sys\nsys._current_frames()\n'])

    def test_reproduced_5_builtins_mapping_access_and_mutation(self):
        self.abort_all(['__builtins__["globals"]()["NEW_KEYS"] = {}\n', '__builtins__["exec"]("NEW_KEYS = {}")\n', 'b = __builtins__\n',
                        '__builtins__.__dict__["x"] = 1\n', '__builtins__["setattr"] = print\n', 'del __builtins__["eval"]\n', 'import sys\nsys.modules["builtins"]\n'])

    def test_all_forms_also_abort_without_a_prior_declaration_and_with_the_member_present(self):
        self.abort_all(['import builtins\nbuiltins.exec("NEW_KEYS = {}")\n', '__builtins__["globals"]()["NEW_KEYS"] = {}\n',
                        'import sys\nsys._getframe().f_globals["NEW_KEYS"] = {}\n'], prefix="")
        self.abort_all(['from builtins import exec as run\nrun("NEW_KEYS = {}")\n'], prefix='NEW_KEYS = {"scan_id", "operator_detection"}\n')

    def test_abort_names_the_construct_and_writes_nothing(self):
        for text, needle in (('import builtins\nbuiltins.exec("x")\n', "builtins"), ('import sys\nsys._getframe().f_globals\n', "_getframe"),
                             ('__builtins__["globals"]\n', "__builtins__")):
            self.write("test_evidence_integration.py", self.D + text)
            before = snapshot(self.root)
            code, out = self.run_script()
            self.assertEqual(code, 3, out)
            self.assertIn(needle, out)
            self.assertIn("nothing written", out.lower())
            self.assertEqual(snapshot(self.root), before)

    def test_ordinary_imports_and_valid_declarations_still_work(self):
        text = ('import sys\nimport os as o\nfrom sys import version_info as vi\nfrom os import path\nfrom . import sibling\n'
                'NEW_KEYS = {"scan_id"}\nprint(sys.version_info, vi, o.sep, path)\n')
        got = self.assert_applied_once(text)
        self.assertIn('NEW_KEYS = {"scan_id", "operator_detection"}\n', got)
        same = 'import sys\nNEW_KEYS = {"scan_id", "operator_detection"}\n'
        self.write("test_evidence_integration.py", same)
        code, out = self.run_script()
        self.assertEqual(code, 0, out)
        self.assertTrue(self.entry(out).rstrip().endswith("already"), self.entry(out))
        self.assertEqual(self.read("test_evidence_integration.py"), same)


class NewKeysReflection(ScriptCase):
    """Fail closed on reflective access to dangerous attributes (getattr, attrgetter, methodcaller, __getattribute__, aliases)."""
    run_with, entry, assert_applied_once, assert_aborts = (NewKeysAst.run_with, NewKeysAst.entry, NewKeysAst.assert_applied_once, NewKeysAst.assert_aborts)
    D = 'NEW_KEYS = {"scan_id"}\n'

    def abort_all(self, texts, prefix=None):
        for text in texts:
            self.assert_aborts((self.D if prefix is None else prefix) + text)

    def test_1_direct_getattr_of_getframe(self):
        self.abort_all(['import sys\nframe_getter = getattr(sys, "_getframe")\n', 'import sys\nframe_getter = getattr(sys, "_getframe", None)\n',
                        'import sys as s\ngetattr(s, "_getframe")()\n'])
        self.abort_all(['import sys\nframe_getter = getattr(sys, "_getframe")\n'], prefix="")          # also before any declaration
        self.assert_aborts('import sys\nframe_getter = getattr(sys, "_getframe")\nNEW_KEYS = {"scan_id"}\n')   # the reproduced order

    def test_2_direct_getattr_of_currentframe(self):
        self.abort_all(['import inspect\nframe_getter = getattr(inspect, "currentframe")\n', 'import inspect as i\ngetattr(i, "currentframe")()\n'])
        self.assert_aborts('import inspect\nframe_getter = getattr(inspect, "currentframe")\nNEW_KEYS = {"scan_id"}\n')

    def test_3_getattr_of_f_globals_followed_by_namespace_mutation(self):
        self.assert_aborts('import sys\n\nframe = getattr(sys, "_getframe")()\nnamespace = getattr(frame, "f_globals")\nnamespace["NEW_KEYS"] = {}\n\nNEW_KEYS = {"scan_id"}\n')
        self.abort_all(['ns = getattr(frame, "f_globals")\nns["NEW_KEYS"] = {}\n', 'getattr(frame, "f_locals")\n', 'getattr(fn, "__globals__")\n', 'getattr(mod, "__dict__")\n',
                        'getattr(g, "gi_frame")\n', 'getattr(c, "cr_frame")\n', 'getattr(a, "ag_frame")\n', 'getattr(tb, "tb_frame")\n', 'getattr(f, "f_back")\n',
                        'getattr(f, "f_builtins")\n'])

    def test_4_aliased_getattr(self):
        self.abort_all(['g = getattr\ng(x, "f_globals")\n', 'g = getattr\nh = g\nh(x, "_getframe")\n', 'import inspect\ng = inspect.getattr_static\ng(x, "f_globals")\n',
                        'import inspect\ninspect.getattr_static(x, "__dict__")\n', 'g: object = getattr\ng(x, "exec")\n'])

    def test_5_and_6_attrgetter_with_sensitive_names(self):
        self.abort_all(['import operator\noperator.attrgetter("_getframe")(sys)\n', 'import operator\noperator.attrgetter("f_globals")(frame)\n',
                        'import operator as op\nop.attrgetter("currentframe")(inspect)\n', 'import operator\noperator.attrgetter("a.b.f_globals")(x)\n',
                        'import operator\noperator.attrgetter("ok", "f_locals")(x)\n'])

    def test_7_imported_and_aliased_attrgetter(self):
        self.abort_all(['from operator import attrgetter\nattrgetter("f_globals")(frame)\n', 'from operator import attrgetter as ag\nag("_getframe")(sys)\n',
                        'import operator\nag = operator.attrgetter\nag("f_globals")(frame)\n', 'from operator import attrgetter as ag\nag2 = ag\nag2("f_locals")\n'])

    def test_8_methodcaller_with_sensitive_method_names(self):
        self.abort_all(['import operator\noperator.methodcaller("exec", "x")(None)\n', 'from operator import methodcaller as mc\nmc("eval", "1")(None)\n',
                        'import operator\noperator.methodcaller("globals")(None)\n', 'import operator\noperator.methodcaller("setattr")(None)\n',
                        'import operator\noperator.methodcaller("vars")(None)\n', 'import operator\noperator.methodcaller("f_globals")(None)\n'])

    def test_9_object_getattribute_with_dangerous_attributes(self):
        self.abort_all(['object.__getattribute__(frame, "f_globals")\n', 'object.__getattribute__(sys, "_getframe")\n', 'frame.__getattribute__("f_locals")\n',
                        'type(x).__getattribute__(x, "__dict__")\n', 'x.__getattr__("exec")\n', 'f = object.__getattribute__\nf(frame, "f_globals")\n',
                        'f = object.__getattribute__\nf(frame, name)\n', 'object.__getattribute__(frame)\n', 'print(object.__getattribute__)\n'])

    def test_10_non_literal_or_assembled_attribute_names(self):
        self.abort_all(['getattr(sys, "_get" + "frame")\n', 'getattr(sys, name)\n', 'getattr(sys, "_get" "frame")\n', 'getattr(sys, f"_get{x}")\n', 'getattr(sys, "".join(parts))\n',
                        'getattr(sys, "_getframe"[::-1])\n', 'getattr(*args)\n', 'getattr(sys, *rest)\n', 'getattr(x)\n', 'import operator\noperator.attrgetter(name)(x)\n',
                        'import operator\noperator.attrgetter("a" + "b")(x)\n', 'import operator\noperator.methodcaller(name)(x)\n', 'object.__getattribute__(x, name)\n',
                        'import operator\noperator.attrgetter(*names)(x)\n', 'map(getattr, [1], ["a"])\n', 'import functools\nfunctools.partial(getattr, sys)("_getframe")\n',
                        'pair = (getattr, 1)\n', 'import inspect\ninspect.getmembers(sys)\n'])

    def test_11_safe_ordinary_reflection_remains_accepted(self):
        text = ('import os\nimport operator\nNEW_KEYS = {"scan_id"}\nsep = getattr(os, "sep")\nopt = getattr(os, "sep", None)\nhas = hasattr(os, "sep")\n'
                'name = operator.attrgetter("name")(os)\nlow = operator.methodcaller("lower")("A")\nsafe = object.__getattribute__(os, "sep")\n')
        got = self.assert_applied_once(text)
        self.assertIn('NEW_KEYS = {"scan_id", "operator_detection"}\n', got)
        self.assertEqual(got.count('getattr(os, "sep")'), 1)
        self.assert_applied_once('from operator import attrgetter as ag\nNEW_KEYS = {"scan_id"}\nv = ag("real_name")(object())\n')

    def test_diagnostics_identify_the_offending_construct(self):
        for text, needles in (('import sys\nx = getattr(sys, "_getframe")\n', ("getattr", "_getframe")),
                              ('from operator import attrgetter as ag\nag("f_globals")\n', ("ag", "f_globals")),
                              ('getattr(sys, "_get" + "frame")\n', ("getattr", "non-literal")),
                              ('import operator\noperator.methodcaller("exec")\n', ("methodcaller", "exec")),
                              ('object.__getattribute__(f, "f_locals")\n', ("__getattribute__", "f_locals"))):
            self.write("test_evidence_integration.py", self.D + text)
            code, out = self.run_script()
            self.assertEqual(code, 3, out)
            for n in needles:
                self.assertIn(n, out)

    def test_12_every_ambiguous_example_aborts_with_all_targets_byte_identical(self):
        for text in ('import sys\nframe_getter = getattr(sys, "_getframe")\nNEW_KEYS = {"scan_id"}\n',
                     'import inspect\nframe_getter = getattr(inspect, "currentframe")\nNEW_KEYS = {"scan_id"}\n',
                     'import sys\nframe = getattr(sys, "_getframe")()\nnamespace = getattr(frame, "f_globals")\nnamespace["NEW_KEYS"] = {}\nNEW_KEYS = {"scan_id"}\n',
                     'import operator\nNEW_KEYS = {"scan_id", "operator_detection"}\noperator.attrgetter("f_globals")(frame)\n',
                     'NEW_KEYS = {"scan_id"}\ngetattr(sys, "_get" + "frame")\n'):
            self.write("test_evidence_integration.py", text)
            before = snapshot(self.root)
            code, out = self.run_script()
            self.assertEqual(code, 3, out)
            self.assertIn("nothing written", out.lower())
            self.assertEqual(snapshot(self.root), before)


def alias_chain(n, base, call, reverse=True, head="import sys\nimport operator\n"):
    """Source text with an alias chain g0 = <base>; g1 = g0; ...; g<n> = g<n-1>, in reversed (g<n> first) or forward order, then `call`."""
    lines = ["g0 = %s\n" % base] + ["g%d = g%d\n" % (i, i - 1) for i in range(1, n + 1)]
    return head + "".join(reversed(lines) if reverse else lines) + call


class NewKeysReflectionFinal(ScriptCase):
    """Fixed-point alias resolution (any length/order), accessor retrieval as a sensitive name, and getmembers imports."""
    run_with, entry, assert_applied_once, assert_aborts = (NewKeysAst.run_with, NewKeysAst.entry, NewKeysAst.assert_applied_once, NewKeysAst.assert_aborts)
    D = 'NEW_KEYS = {"scan_id"}\n'

    def abort_all(self, texts, prefix=None):
        for text in texts:
            self.assert_aborts((self.D if prefix is None else prefix) + text)

    def test_1_six_link_reversed_getattr_alias_chain(self):
        self.assert_aborts('import sys\ng6 = g5\ng5 = g4\ng4 = g3\ng3 = g2\ng2 = g1\ng1 = g0\ng0 = getattr\ng6(sys, "_getframe")\nNEW_KEYS = {"scan_id"}\n')
        for n in (1, 2, 5, 6, 7, 8, 25, 60):
            for rev in (True, False):
                self.assert_aborts(alias_chain(n, "getattr", 'g%d(sys, "_getframe")\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))
                self.assert_aborts(alias_chain(n, "getattr", 'g%d(f, "f_globals")["NEW_KEYS"] = {}\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))

    def test_2_long_reversed_attrgetter_and_methodcaller_chains(self):
        for n in (7, 12, 30):
            for rev in (True, False):
                self.assert_aborts(alias_chain(n, "operator.attrgetter", 'g%d("f_globals")(frame)\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))
                self.assert_aborts(alias_chain(n, "operator.attrgetter", 'g%d("_getframe")(sys)\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))
                self.assert_aborts(alias_chain(n, "operator.methodcaller", 'g%d("exec", "x")(None)\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))
                self.assert_aborts(alias_chain(n, "getattr", 'g%d(sys, name)\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))            # non-literal name
        self.assert_aborts(alias_chain(9, "attrgetter", 'g9("f_locals")(f)\nNEW_KEYS = {"scan_id"}\n', head="from operator import attrgetter\n"))
        self.assert_aborts(alias_chain(9, "getattr_static", 'g9(f, "__dict__")\nNEW_KEYS = {"scan_id"}\n', head="from inspect import getattr_static\n"))

    def test_3_alias_chains_to_dunder_accessors(self):
        for n in (3, 8, 20):
            for rev in (True, False):
                self.assert_aborts(alias_chain(n, "object.__getattribute__", 'g%d(frame, "f_globals")\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))
                self.assert_aborts(alias_chain(n, "object.__getattr__", 'g%d(frame, "f_locals")\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))
                self.assert_aborts(alias_chain(n, "type(x).__getattribute__", 'g%d(x, name)\nNEW_KEYS = {"scan_id"}\n' % n, reverse=rev))
        self.abort_all([alias_chain(4, "object.__getattribute__", 'g4(frame)\n')])                                                  # no determinable name

    def test_4_getattr_retrieving_the_getattribute_accessor(self):
        self.assert_aborts('import test_evidence_integration as me\ngetattr(me, "__getattribute__")("__dict__")["NEW_KEYS"] = {}\nNEW_KEYS = {"scan_id"}\n')
        self.abort_all(['getattr(me, "__getattribute__")\n', 'getattr(me, "__getattribute__", None)("__dict__")\n', 'g = getattr\ng(me, "__getattribute__")("__dict__")\n'])

    def test_5_attrgetter_of_the_accessor(self):
        self.assert_aborts('import operator\noperator.attrgetter("__getattribute__")(me)("__dict__")["NEW_KEYS"] = {}\nNEW_KEYS = {"scan_id"}\n')
        self.abort_all(['import operator\noperator.attrgetter("__getattr__")(me)\n', 'from operator import attrgetter as ag\nag("__getattribute__")(me)\n',
                        'import operator\noperator.attrgetter("ok", "__getattribute__")(me)\n'])

    def test_6_methodcaller_of_the_accessor(self):
        self.assert_aborts('import operator\noperator.methodcaller("__getattribute__", "__dict__")(me)["NEW_KEYS"] = {}\nNEW_KEYS = {"scan_id"}\n')
        self.abort_all(['import operator\noperator.methodcaller("__getattr__", "f_globals")(me)\n', 'from operator import methodcaller as mc\nmc("__getattribute__", "x")(me)\n'])

    def test_7_getattr_and_equivalents_for_the_getattr_accessor(self):
        self.abort_all(['getattr(me, "__getattr__")("f_globals")\n', 'import operator\noperator.attrgetter("__getattr__")(me)("__dict__")\n',
                        'import operator\noperator.methodcaller("__getattr__", "__dict__")(me)\n', 'object.__getattribute__(me, "__getattr__")("__dict__")\n',
                        'import inspect\ninspect.getattr_static(me, "__getattr__")\n', 'getattr(me, "getattr")\n', 'import operator\noperator.attrgetter("attrgetter")(operator)\n'])

    def test_8_from_inspect_import_getmembers_as_alias(self):
        self.abort_all(['from inspect import getmembers as gm\ngm(sys)\n', 'from inspect import getmembers\ngetmembers(sys)\n', 'from inspect import getmembers as a\nb = a\nc = b\nc(sys)\n',
                        'from inspect import getmembers as gm\n', 'import inspect\ninspect.getmembers(sys)\n', 'import inspect as i\ni.getmembers(sys)\n'])

    def test_9_from_inspect_import_getmembers_static_as_alias(self):
        self.abort_all(['from inspect import getmembers_static as gms\ngms(sys)\n', 'from inspect import getmembers_static\n', 'from inspect import getmembers_static as a\nb = a\nb(sys)\n',
                        'import inspect\ninspect.getmembers_static(sys)\n', 'from inspect import (getattr_static, getmembers_static as gms)\n'])

    def test_conflicting_or_ambiguous_alias_assignments_abort(self):
        self.abort_all(['g = getattr\ng = len\ng(x, "a")\n', 'g = getattr\ng = object.__getattribute__\n', 'import operator\ng = getattr\ng = operator.attrgetter\n',
                        'g = getattr\nfor g in ():\n    pass\n', 'g = getattr\ndef g(): pass\n', 'g = getattr\ng += 1\n', 'g = getattr\ng, h = 1, 2\n',
                        'getattr = len\n', 'def getattr(a, b):\n    pass\n', 'g = getattr\nwith open("x") as g:\n    pass\n'])

    def test_10_every_ambiguous_case_leaves_all_targets_byte_identical(self):
        for text in (alias_chain(6, "getattr", 'g6(sys, "_getframe")\n') + self.D, 'getattr(me, "__getattribute__")("__dict__")["NEW_KEYS"] = {}\n' + self.D,
                     'from inspect import getmembers as gm\ngm(sys)\n' + self.D, 'from inspect import getmembers_static as gms\ngms(sys)\n' + self.D,
                     'import operator\noperator.methodcaller("__getattribute__", "__dict__")(me)\n' + self.D, self.D + 'g = getattr\ng = len\n'):
            self.write("test_evidence_integration.py", text)
            before = snapshot(self.root)
            code, out = self.run_script()
            self.assertEqual(code, 3, out)
            self.assertIn("nothing written", out.lower())
            self.assertEqual(snapshot(self.root), before)

    def test_diagnostics_name_the_construct(self):
        for text, needles in ((alias_chain(6, "getattr", 'g6(sys, "_getframe")\n') + self.D, ("g6", "_getframe")),
                              ('getattr(me, "__getattribute__")\n', ("getattr", "__getattribute__")),
                              ('from inspect import getmembers as gm\n', ("import of getmembers",)),
                              ('g = getattr\ng = len\n', ("conflicting alias assignment of g",))):
            self.write("test_evidence_integration.py", self.D + text if text.endswith("\n") and "NEW_KEYS" not in text else text)
            code, out = self.run_script()
            self.assertEqual(code, 3, out)
            for n in needles:
                self.assertIn(n, out)

    def test_11_safe_ordinary_reflection_remains_accepted(self):
        text = ('import os\nimport operator\nfrom operator import attrgetter as ag\nNEW_KEYS = {"scan_id"}\nsep = getattr(os, "sep")\nopt = getattr(os, "sep", None)\n'
                'has = hasattr(os, "sep")\ng = getattr\nh = g\nv = h(os, "sep")\nname = operator.attrgetter("name")(os)\nname2 = ag("real")(object())\n'
                'low = operator.methodcaller("lower")("A")\nsafe = object.__getattribute__(os, "sep")\n')
        got = self.assert_applied_once(text)
        self.assertIn('NEW_KEYS = {"scan_id", "operator_detection"}\n', got)
        self.assert_applied_once(alias_chain(40, "getattr", 'v = g40(os, "sep")\nNEW_KEYS = {"scan_id"}\n', head="import os\n"))     # long safe chains are fine
        self.assert_applied_once('import inspect\nNEW_KEYS = {"scan_id"}\nsig = inspect.signature(len)\n')


if __name__ == "__main__":
    unittest.main()
