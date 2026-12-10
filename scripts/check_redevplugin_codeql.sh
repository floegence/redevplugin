#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${TMPDIR:-}" ]]; then
  echo 'TMPDIR must point to the external test run directory' >&2
  exit 1
fi
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Djava.io.tmpdir=$TMPDIR -Duser.home=$TMPDIR"

cli=${REDEVPLUGIN_CODEQL_CLI:-codeql}
version=$("$cli" version --format=json | node -p 'JSON.parse(require("fs").readFileSync(0,"utf8")).version')
if [[ $version != 2.27.3 ]]; then
  echo 'CodeQL CLI bundle 2.27.3 is required for the local scan' >&2
  exit 1
fi
default_evidence=$(git rev-parse --path-format=absolute --git-common-dir)/redevplugin-gate
out=${REDEVPLUGIN_GATE_EVIDENCE_DIR:-$default_evidence}/codeql
work=$(mktemp -d "${TMPDIR:-/tmp}/redevplugin-codeql.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$out" "$work/source"
tree=$(git write-tree)
git archive "$tree" | tar -x -C "$work/source"
for language in actions go javascript rust; do
  mode=none
  if [[ $language == go ]]; then mode=autobuild; fi
  echo "Scanning $language with CodeQL $version"
  "$cli" database create "$work/db" --language="$language" --build-mode="$mode" --source-root="$work/source" --common-caches="$work/cache" --threads=4
  "$cli" database analyze "$work/db" "codeql/$language-queries:codeql-suites/$language-code-scanning.qls" --format=sarifv2.1.0 --output="$work/$language.sarif" --common-caches="$work/cache" --threads=4
  node -e '
    const { runs } = JSON.parse(require("node:fs").readFileSync(process.argv[1]));
    if (!Array.isArray(runs) || runs.length !== 1 || !Array.isArray(runs[0].results)) throw Error("missing CodeQL results");
    const invocations = runs[0].invocations;
    if (!Array.isArray(invocations) || !invocations.length || invocations.some(call => call.executionSuccessful !== true || call.toolExecutionNotifications?.some(notice => notice.level === "error"))) throw Error("CodeQL extraction or analysis failed");
    console.log(process.argv[2], "findings:", runs[0].results.length);
  ' "$work/$language.sarif" "$language"
  mv "$work/$language.sarif" "$out/$language.sarif"
  rm -rf -- "$work/db"
done
