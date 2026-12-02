r"""Phase 8 strict scan-id fix, AI-only conversation pointers and runtime batch-download tests (delta on top of the batch-fix state).
Run from the repository root AFTER copying the bundle's thread_reconstruction.py (ENGINE_VERSION 8.9):  python apply_phase8_scanid_fix.py

Edits report.py (strict scan-id guard), app.py (conversation pointer in every AI-only per-email evidence block) and
test_evidence_integration.py (new regression tests in the existing ThreadBatchReports class).

State rule (per operation): applied ONLY when the new text occurs exactly once AND the old text occurs zero times; to be applied only
when the old text occurs exactly once AND the new text zero times. Anything else (including old and new coexisting) is a mixed or
unexpected state: NOTHING is written (exit 1). All anchors of all files are validated in memory before the first write.

app.py must be in the expected batch-fix state (the helpers _batch_conv_ref, _batch_thread_appendix and _thread_block present in their
expected form) or the script fails closed.

Writing is transactional: every temporary file is prepared BEFORE any destination is replaced; if a replacement fails, every file already
replaced is restored from its original bytes; all temporary files created by this script are removed on success and on failure (files it
did not create are never touched). If a restore itself fails, the script preserves the original bytes in a unique exclusive recovery backup and prints its exact path. Recovery backups are retained separately from temporary-file cleanup. Line endings
are preserved and reruns are idempotent."""
import ast, os, re, sys, tempfile, shutil

TESTS_NEW = r'''        self.assertEqual(src.count("{_thread_block}"), 3)  # three aggregate downloads, one appendix each (runtime check below)

    def test_malformed_nonempty_scan_id_never_exposes_conversations(self):
        import thread_reconstruction as TR
        x = self.mail("x2", "xavier@example.com", day=6, subject="Unrelated X")
        y = self.mail("y2", "yolanda@example.com", day=7, subject="Unrelated Y")
        x["scan_id"] = y["scan_id"] = "BAD-ID"
        thr = TR.reconstruct([x, y])
        self.assertEqual(report.thread_section_md(x, thr), [])
        self.assertEqual(report.thread_section_md(y, thr), [])
        self.assertEqual(TR.conversation_ids(thr, "BAD-ID"), [])
        self.assertEqual(TR.thread_md(thr, "BAD-ID"), [])
        self.assertEqual("\n".join(TR.batch_thread_md(thr)).count("### CONV-"), 2)   # the whole-batch view still holds both

    def test_trailing_newline_scan_id_is_not_a_valid_fingerprint(self):
        import thread_reconstruction as TR
        sid = ia.scan_id_for(b"newline-case") + "\n"
        self.assertFalse(TR.is_valid_scan_id(sid))
        self.assertTrue(TR.is_valid_scan_id(sid[:-1]))
        p = self.mail("dup", "pat@example.com", day=1, subject="One")
        q = self.mail("dup", "quinn@example.net", day=2, subject="Two")      # same Message-ID, different sender/subject/date
        p["scan_id"] = q["scan_id"] = sid
        thr = TR.reconstruct([p, q])
        codes = [f["code"] for f in thr["findings"]]
        self.assertIn("message_id_collision", codes)
        self.assertNotIn("duplicate_message", codes)                          # never merged on a malformed fingerprint
        self.assertEqual(len(thr["conversations"]), 2)
        self.assertEqual(sum(c["size"] for c in thr["conversations"]), 2)
        self.assertEqual(TR.conversation_ids(thr, sid), [])
        self.assertEqual(report.thread_section_md(p, thr), [])

    def test_valid_scan_ids_select_the_correct_complete_conversation(self):
        import thread_reconstruction as TR
        a1, a2, a3 = self.conv_a()
        b1, b2 = self.conv_b()
        thr = TR.reconstruct([b1, a2, b2, a1, a3])
        ids_a = {tuple(TR.conversation_ids(thr, r["scan_id"])) for r in (a1, a2, a3)}
        ids_b = {tuple(TR.conversation_ids(thr, r["scan_id"])) for r in (b1, b2)}
        self.assertEqual(len(ids_a), 1)
        self.assertEqual(len(ids_b), 1)
        self.assertNotEqual(ids_a, ids_b)
        self.assertEqual(len(next(iter(ids_a))), 1)
        sec = "\n".join(report.thread_section_md(a3, thr))
        for r in (a1, a2, a3):
            self.assertIn(r["scan_id"], sec)
        for r in (b1, b2):
            self.assertNotIn(r["scan_id"], sec)

    def test_batch_downloads_built_at_runtime_have_one_appendix_and_correct_pointers(self):
        import ast
        import hashlib
        import thread_reconstruction as TR
        a1, a2, a3 = self.conv_a()
        b1, b2 = self.conv_b()
        results = [a1, b1, a2, b2, a3]
        items = [{"position": i + 1, "row": i + 2, "result": r, "_raw": None} for i, r in enumerate(results)]
        thr = TR.reconstruct(results)
        cid = {r["scan_id"]: TR.conversation_ids(thr, r["scan_id"])[0] for r in results}
        self.assertEqual(len(set(cid.values())), 2)
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py"), encoding="utf-8").read()
        stmts = None
        for node in ast.walk(ast.parse(src)):
            body = getattr(node, "body", None)
            if not isinstance(body, list):
                continue
            named = [(i, tg.id) for i, s_ in enumerate(body) if isinstance(s_, ast.Assign) for tg in s_.targets if isinstance(tg, ast.Name)]
            first = [i for i, n in named if n == "_batch_items_for_dl"]
            last = [i for i, n in named if n == "combined_batch_md"]
            if first and last and first[0] < last[0]:
                stmts = body[first[0]:last[0] + 1]
                break
        self.assertIsNotNone(stmts)
        ns = {"st": types.SimpleNamespace(session_state={"qwen_batch_items": items}), "thread_reconstruction": TR,
              "build_report": report.build_report, "scan_evidence_md": report.scan_evidence_md, "hashlib": hashlib,
              "redact_md": lambda text, res: text, "_origin_intel_markdown": lambda *a, **k: "",
              "_domain_intel_markdown": lambda *a, **k: "", "cleaned_summary": "AI SUMMARY", "saved_batch": {"count": len(items)}}
        exec(compile(ast.Module(body=stmts, type_ignores=[]), "app.py::batch", "exec"), ns)
        downloads = {"ai-only": ns["ai_only_batch_md"], "machine-only": ns["machine_only_batch_md"], "combined": ns["combined_batch_md"]}
        for label, md in downloads.items():
            with self.subTest(download=label):
                self.assertEqual(md.count("### CONV-"), 2)                       # each conversation exactly once
                self.assertEqual(md.count("## Email Thread Reconstruction"), 1)  # a single whole-batch appendix
                for r in results:
                    self.assertIn(r["scan_id"], md)
                for it in items:
                    hdr = "### Email #%d (CSV Row %d)" % (it["position"], it["row"])
                    self.assertIn(hdr, md)
                    start = md.index(hdr)
                    nxt = md.find("### Email #", start + len(hdr))
                    block = md[start:(nxt if nxt != -1 else len(md))]
                    mine = cid[it["result"]["scan_id"]]
                    self.assertIn("_Email thread: %s (" % mine, block)           # pointer to the correct conversation id
                    for other in set(cid.values()) - {mine}:
                        self.assertNotIn("_Email thread: %s (" % other, block)
        self.assertEqual(downloads["ai-only"].count("## 9. Evidence register (scanner)"), len(items))      # registers stay per email
        self.assertEqual(downloads["machine-only"].count("## 9. Evidence register (scanner)"), len(items))
'''

OPS = {
 "report.py": [(
  '        if not (isinstance(sid, str) and sid.strip()) or not isinstance(thread, dict):',
  '        if not _tr.is_valid_scan_id(sid) or not isinstance(thread, dict):')],
 "app.py": [(
  '+ "\\n".join(_bi_tail)\n',
  '+ "\\n".join(_bi_tail) + _batch_conv_ref(_bi_result)\n')],
 "test_evidence_integration.py": [(
  '        self.assertEqual(src.count("{_thread_block}"), 3)                    # AI-only, machine-only and combined: one appendix each\n',
  TESTS_NEW)],
}

for _name, _ops in OPS.items():                                   # design guard: new text must never contain the old text
    for _old, _new in _ops:
        if _old in _new:
            print("internal error: operation for %s keeps its old anchor inside the new text" % _name); sys.exit(2)

def rd(p):
    with open(p, "rb") as f:
        return f.read().decode("utf-8")

try:
    tree = ast.parse(rd("thread_reconstruction.py"))
except (OSError, SyntaxError, ValueError) as exc:
    print("thread_reconstruction.py: NOT changed - cannot read/parse (%s). No file was modified." % type(exc).__name__); sys.exit(1)
funcs = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
ver = [n.value for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ENGINE_VERSION" for t in n.targets)]
problems = sorted({"is_valid_scan_id", "batch_thread_md", "conversation_ids", "thread_md"} - funcs)
if len(ver) != 1 or not (isinstance(ver[0], ast.Constant) and ver[0].value == "8.9"):
    problems.append("ENGINE_VERSION is not the literal '8.9'")
if problems:
    print("thread_reconstruction.py: NOT changed - installed engine mismatch: %s. Copy the bundle's thread_reconstruction.py first. No file was modified." % "; ".join(problems))
    sys.exit(1)

def app_state_problems(s):
    """app.py must hold the batch-fix helpers in their expected form (checked in both the pre- and post-patch state)."""
    need = (
        ("def _batch_conv_ref(_res):", 1),
        ('_ids = thread_reconstruction.conversation_ids(_batch_thr, _res.get("scan_id"))', 1),
        ('_batch_thread_appendix = "\\n".join(thread_reconstruction.batch_thread_md(_batch_thr)) if _batch_thr else ""', 1),
        ('_thread_block = ("\\n\\n---\\n\\n" + _batch_thread_appendix) if _batch_thread_appendix else ""', 1),
        ("{_thread_block}", 3),
        ("+ _batch_conv_ref(_bi_result)", None),            # machine-only pointer (and, after this patch, the AI-only one): at least once
    )
    out = []
    for text, count in need:
        c = s.count(text)
        if (count is None and c < 1) or (count is not None and c != count):
            out.append("%r found %d time(s)%s" % (text[:60], c, "" if count is None else ", expected %d" % count))
    return out

plans, failed = {}, []
for name, ops in OPS.items():
    try:
        s = rd(name)
    except OSError as exc:
        failed.append((name, "cannot read (%s)" % exc)); continue
    eol = "\r\n" if "\r\n" in s else "\n"
    if name == "app.py":
        bad = app_state_problems(s)
        if bad:
            failed.append((name, "not in the expected batch-fix state: " + "; ".join(bad))); continue
    changed = False
    for old, new in ops:
        o, n = old.replace("\n", eol), new.replace("\n", eol)
        co, cn = s.count(o), s.count(n)
        if cn == 1 and co == 0:
            continue                                              # already applied
        if co == 1 and cn == 0:
            s = s.replace(o, n, 1); changed = True
        else:
            failed.append((name, "unexpected or mixed state (old anchor x%d, new anchor x%d): %r" % (co, cn, old.strip()[:60]))); break
    else:
        plans[name] = (s if changed else None)
if failed:
    for name, why in failed:
        print("%s: NOT changed - %s" % (name, why))
    print("\nSUMMARY: validation failed - no file was modified")
    sys.exit(1)

todo = [(n, new) for n, new in plans.items() if new is not None]
for n, new in plans.items():
    if new is None:
        print("%s: already applied" % n)
created, orig, tmps, done = set(), {}, {}, []      # created = temp files THIS script made: the only files it will ever delete

def make_tmp(dest, data, tag):
    """Unique new file beside dest (mkstemp is O_EXCL: an existing file is never overwritten); permissions copied from dest."""
    fd, path = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(dest)), prefix="." + os.path.basename(dest) + ".", suffix=".phase8." + tag)
    created.add(path)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    try:
        shutil.copymode(dest, path)
    except OSError:
        pass
    return path

def make_recovery_backup(dest, data):
    """Write original bytes to a unique, exclusive backup beside dest; never track it as a cleanup temp."""
    fd, path = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(dest)), prefix="." + os.path.basename(dest) + ".", suffix=".phase8.recovery.bak")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.remove(path)
        except OSError:
            pass
        raise
    return path

def cleanup():
    """Remove every temp file this script created. Returns the paths that could NOT be removed; those stay tracked in `created`."""
    remaining = []
    for tp in sorted(created):
        try:
            if os.path.exists(tp):
                os.remove(tp)
            created.discard(tp)
        except OSError:
            remaining.append(tp)
    return sorted(remaining)

def finish(code, msg):
    remaining = cleanup()
    if remaining and code == 0:
        msg = "destination files were updated, but temporary-file cleanup failed (not ok)"
    print("\nSUMMARY: " + msg)
    if remaining:
        print("CLEANUP FAILED: these temporary files remain and must be deleted manually:")
        for tp in remaining:
            print("  " + tp)
        code = code or 1
    sys.exit(code)

if not todo:
    finish(0, "ok (nothing to change)")
try:                                                         # prepare EVERY temp file before replacing any destination
    for n, new in todo:
        with open(n, "rb") as f:
            orig[n] = f.read()
        tmps[n] = make_tmp(n, new.encode("utf-8"), "tmp")
except OSError as exc:
    for n, _ in todo:
        print("%s: NOT changed - could not prepare temporary files" % n)
    finish(1, "preparing temporary files failed (%s). No destination file was replaced." % exc)

failure = None
for n, _ in todo:
    try:
        os.replace(tmps[n], n)
        created.discard(tmps[n])                             # consumed by the replace
        done.append(n)
        print("%s: updated" % n)
    except OSError as exc:
        failure = (n, exc)
        print("%s: NOT changed - replace failed: %s" % (n, exc))
        break

if failure:
    restored, not_restored, backed_up, backup_failed = [], [], [], []
    for n in done:                                           # put the ORIGINAL bytes back (unique temp + atomic replace)
        try:
            rt = make_tmp(n, orig[n], "restore")
            os.replace(rt, n)
            created.discard(rt)
            restored.append(n)
        except OSError:
            not_restored.append(n)
            try:
                backed_up.append((n, make_recovery_backup(n, orig[n])))
            except OSError as backup_exc:
                backup_failed.append((n, backup_exc))
    for n, _ in todo:
        if n not in done and n != failure[0]:
            print("%s: NOT changed - an earlier replace failed" % n)
    if not_restored:
        print("RECOVERY FAILED: original bytes could not be restored for: %s (these destinations may hold updated content)." % ", ".join(not_restored))
        for n, path in backed_up:
            print("RECOVERY BACKUP: %s -> %s" % (n, path))
        if backup_failed:
            print("RECOVERY BACKUP FAILED: original bytes could not be saved for:")
            for n, exc in backup_failed:
                print("  %s (%s)" % (n, exc))
        finish(1, "a replace failed (%s: %s); recovery failed for %s; backups created: %d; backup failures: %d"
               % (failure[0], failure[1], ", ".join(not_restored), len(backed_up), len(backup_failed)))
    finish(1, "a replace failed (%s: %s). Recovery succeeded: %s restored to their original bytes; no file is left partially updated."
              % (failure[0], failure[1], ", ".join(restored) or "no earlier file had been replaced"))
finish(0, "ok")
