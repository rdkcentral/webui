#!/bin/bash
#
# Parse-check every .jst template in the WebUI with the jst compiler.
#
# Usage:
#   ./scripts/jst_parse_check.sh            # uses 'jst' from PATH
#   JST_BIN=/path/to/jst ./scripts/jst_parse_check.sh
#
# Exit status:
#   0 - all templates parsed successfully
#   1 - one or more templates failed
#   2 - jst binary not found / usage error
#
# Notes:
#   - Runs 'jst --parse-only' from inside each template's directory so
#     relative include() paths resolve the same way they do in jst_tests.
#   - A template is marked FAIL if jst exits non-zero, writes to stderr,
#     or produces empty output.
#   - This checks template compilation only; it does not render templates
#     or validate page logic.

set -u

JST_BIN="${JST_BIN:-jst}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

die() {
	echo "ERROR: $*" >&2
	exit 2
}

command -v "$JST_BIN" >/dev/null 2>&1 || \
	die "jst binary '$JST_BIN' not found. Install it or set JST_BIN=/path/to/jst"

pass=0
fail=0
failed_list=""

while IFS= read -r -d '' jst_file; do
	rel="${jst_file#"$REPO_ROOT"/}"
	dir="$(dirname "$jst_file")"
	base="$(basename "$jst_file")"
	tmp_out="$(mktemp)"
	tmp_err="$(mktemp)"

	if (cd "$dir" && "$JST_BIN" --parse-only "./$base" >"$tmp_out" 2>"$tmp_err"); then
		if [ -s "$tmp_out" ] && [ ! -s "$tmp_err" ]; then
			pass=$((pass + 1))
		else
			fail=$((fail + 1))
			failed_list="${failed_list}${rel}"$'\n'
			echo "FAIL: $rel"
			[ -s "$tmp_err" ] && sed 's/^/    /' "$tmp_err"
			[ ! -s "$tmp_out" ] && echo "    (empty output)"
		fi
	else
		fail=$((fail + 1))
		failed_list="${failed_list}${rel}"$'\n'
		echo "FAIL: $rel"
		[ -s "$tmp_err" ] && sed 's/^/    /' "$tmp_err"
	fi

	rm -f "$tmp_out" "$tmp_err"
done < <(find "$REPO_ROOT/source/Styles" -type f -name '*.jst' -print0 | sort -z)

echo "-----------------------------------------"
echo "JST parse check: total=$((pass + fail)) passed=$pass failed=$fail"

if [ "$fail" -gt 0 ]; then
	echo "Failed templates:"
	printf '%s' "$failed_list"
	exit 1
fi

exit 0
