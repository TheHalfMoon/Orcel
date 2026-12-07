# The OpenCodeReview exact-range evidence of the trusted review gate, run by
# ocr-delegation-evidence.sh with `python3 -I -B` from main's checkout. It
# checks the preview against the exact range, asks OCR for the rules of the
# reviewable files, and writes ocr-evidence.json and ocr-rules.json.
import hashlib
import json
import os
import subprocess

base = os.environ["BASE_SHA"]
head = os.environ["HEAD_SHA"]
with open(os.environ["OCR_OUT"] + "/ocr-preview.json", encoding="utf-8") as handle:
    preview = json.load(handle)
if preview.get("from") != base or preview.get("to") != head or preview.get("merge_base") != base:
    raise SystemExit("OCR preview does not match the exact PR range")
files = []
for entry in preview.get("reviewable_files", []):
    path = entry.get("path") if isinstance(entry, dict) else entry
    if not isinstance(path, str) or not path or path.startswith("-") or "\x00" in path:
        raise SystemExit("OCR returned an invalid reviewable path")
    files.append(path)
rules = {"groups": []}
if files:
    completed = subprocess.run(
        [os.environ["OCR_BIN"], "delegate", "rule", "--format", "json", "--", *files],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
    )
    rules = json.loads(completed.stdout)
encoded = json.dumps(rules, sort_keys=True, separators=(",", ":")).encode()
evidence = {
    "schema_version": "1",
    "tool": "@alibaba-group/open-code-review@1.12.9",
    "base_sha": base,
    "head_sha": head,
    "total_files": preview.get("total_files"),
    "reviewable_count": preview.get("reviewable_count"),
    "excluded_count": preview.get("excluded_count"),
    "reviewable_files": files,
    "rule_groups": len(rules.get("groups", [])),
    "rules_sha256": hashlib.sha256(encoded).hexdigest(),
}
with open(os.environ["OCR_OUT"] + "/ocr-evidence.json", "w", encoding="utf-8") as handle:
    json.dump(evidence, handle, indent=2, sort_keys=True)
    handle.write("\n")
with open(os.environ["OCR_OUT"] + "/ocr-rules.json", "w", encoding="utf-8") as handle:
    json.dump(rules, handle)
print(f"OCR exact-range evidence: {evidence['reviewable_count']} reviewable, {evidence['excluded_count']} excluded")
