#!/usr/bin/env bash
# The OpenCodeReview delegation evidence of the trusted review gate
# (.github/workflows/review-gate.yml, job checks). The gate runs it from main's
# checkout, with the candidate's checkout as the working directory: OCR reads
# the candidate's files as data, and nothing from the candidate is run.
#
# Needs: BASE_SHA, HEAD_SHA (validated by review-gate-decision.mjs), OCR_BIN
# (checksum-checked), OCR_OUT (an empty directory) and TRUSTED (main's
# checkout). Exits 0 only when the preview matches the exact range and the
# evidence is written.
set -euo pipefail
git cat-file -e "$BASE_SHA^{commit}"
git cat-file -e "$HEAD_SHA^{commit}"
test "$(git rev-parse HEAD)" = "$HEAD_SHA"
test "$(git merge-base "$BASE_SHA" "$HEAD_SHA")" = "$BASE_SHA"
# OCR reads its rules from the working tree, here the pull request's. A change
# to them could take the pull request's own files out of its review.
if ! git diff --quiet "$BASE_SHA" "$HEAD_SHA" -- .opencodereview; then
  echo "::error::This pull request changes .opencodereview; that needs its own review outside this gate."
  exit 1
fi
"$OCR_BIN" delegate preview --format json --from "$BASE_SHA" --to "$HEAD_SHA" | tee "$OCR_OUT/ocr-preview.json"
# Isolated: this runs inside the candidate's checkout, whose files must not be importable.
python3 -I -B "$TRUSTED/.github/scripts/ocr-delegation-evidence.py"
