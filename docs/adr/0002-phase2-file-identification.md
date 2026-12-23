# ADR 0002: Phase 2: file identification, hashing, evidence store

Status: accepted; AMENDED by ADR 0003 (security hardening). Where they differ, 0003 wins.

## Decisions
1. **Own signature + structural detector, no libmagic.** Avoids a native dependency on
   Windows. PE is validated structurally (MZ, e_lfanew in range, `PE\0\0`); ZIP is
   opened to distinguish OOXML/JAR/plain zip. An MZ file failing PE validation is
   `dos_mz` and produces a `malformed_pe` finding rather than being called a PE.
2. **Scripts are heuristic.** Text is classified as ps1/bat/vbs/js by counting distinct
   regex hits (>= 2). Confidence is reported as "heuristic" and can be wrong.
3. **Claimed vs actual** is judged by a table of (extension -> accepted actual types).
   Filename tricks (double extension, bidi override, trailing dot/space, padding) are
   separate flags. Windows semantics are mimicked (trailing dots/spaces ignored).
4. **Producer weights are provisional** and live in `claims.py` / `scanner/__init__.py`.
   Phase 4 moves them into config and the risk engine decides what they mean.
   Weight 0 "identified" finding is always emitted so explanations can cite the type.
5. **One handle per scan** for hashing + detection; size/mtime compared before/after
   (`scanner.unstable_file` finding). This narrows but does not close TOCTOU.
6. **Symlinks/non-regular files are skipped**, directory walking never follows links.
7. **Evidence IDs persisted** via a SQLite autoincrement table (`EvidenceStore.next_id`),
   resolving the ADR 0001 limitation. Gaps in ID numbering are possible and harmless.
8. **MD5/SHA-1 computed only for IOC compatibility**; SHA-256 is the entity key.

## Limitations (be honest in the final write-up)
- Parsing runs in-process. The Phase 3 PE analyzer must run in an isolated subprocess
  with limits; this phase only does bounded header reads and zip central-directory listing.
- A zip with huge entry counts is only partially mitigated (cap reported, memory
  bounded by file size limit). No decompression is performed, so zip bombs aren't expanded.
- Polyglot files (valid as two formats) are reported as the first format matched.
- Self-extractors/overlays (PE + appended archive) are not examined until Phase 3.
- Script detection can misclassify; absence of a script finding is not evidence of safety.
- Windows-specific traps not yet covered: NTFS alternate data streams, 8.3 short
  names, reparse points other than symlinks.
- Not yet run on Windows.
