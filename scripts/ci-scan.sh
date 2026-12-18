#!/usr/bin/env bash
# Sensitive-pattern scan for the shipped tree. Extracted from
# .github/workflows/ci.yml so the exact CI logic is testable offline.
#
# Usage:
#   bash scripts/ci-scan.sh [LIST_FILE] [EXTRA_FILE ...]
# LIST_FILE defaults to FILE-LIST.txt; every non-empty line is a
# path relative to the current directory (the repo root in CI).
# EXTRA_FILEs (e.g. the sanitized public-verification.txt) are
# scanned in addition to the manifest. No directory exclusions:
# every listed file is scanned.
#
# Exit codes (distinct on purpose):
#   0  clean, or only exact-allowlisted synthetic lines
#   1  sensitive-pattern hits (HIT lines on stdout)
#   2  scan/read error (SCAN-ERROR lines): list missing/empty,
#      a listed file missing/unreadable/not regular, grep error.
#      A read failure is never reported as "no hits".
#
# Log hygiene: a HIT line carries only "path:line rule=name".
# The matched line content is never printed, so a real secret
# that trips the scan does not leak into the CI log.
#
# bash -e safety: GitHub Actions runs steps with `bash -e`
# (plus pipefail), and those options reach this script. Every
# grep invocation therefore runs in a condition context
# (`cmd || status=$?`) and its status is interpreted explicitly:
# 0 = hits, 1 = no hits (clean, not an error), >=2 = scan error.
# The pre-extraction inline version read $? after a plain
# assignment, so under -e a clean tree aborted before the check.
set -u

list_file="${1:-FILE-LIST.txt}"
if [ "$#" -ge 1 ]; then shift; fi

if [ "$list_file" = "-h" ] || [ "$list_file" = "--help" ]; then
  echo "usage: ci-scan.sh [LIST_FILE] [EXTRA_FILE ...]"
  echo "exit: 0 clean | 1 hits | 2 scan/read error"
  exit 0
fi

if [ ! -f "$list_file" ] || [ ! -r "$list_file" ]; then
  echo "SCAN-ERROR list=$list_file reason=missing-or-unreadable"
  exit 2
fi

files=()
while IFS= read -r entry || [ -n "$entry" ]; do
  entry="${entry%$'\r'}"
  if [ -n "$entry" ]; then files+=("$entry"); fi
done < "$list_file"

if [ "${#files[@]}" -eq 0 ]; then
  echo "SCAN-ERROR list=$list_file reason=empty-refusing-to-scan-nothing"
  exit 2
fi
for extra in "$@"; do files+=("$extra"); done

# Preflight: every file to scan must exist and be readable.
# Checked up front so a missing file is a scan error (exit 2),
# never silently treated as clean by a later grep.
read_errors=0
for f in "${files[@]}"; do
  if [ ! -f "$f" ] || [ ! -r "$f" ]; then
    echo "SCAN-ERROR file=$f reason=missing-or-unreadable"
    read_errors=$((read_errors + 1))
  fi
done
if [ "$read_errors" -gt 0 ]; then exit 2; fi

# Exact-line allowlist: known synthetic values, exempted only
# as an exact "path:full-line-content" match -- never per file
# or per directory, and a changed value on the same line hits.
# "@@" inside an entry is an anti-self-flag split marker removed
# at runtime, so this script (itself in FILE-LIST.txt) does not
# trip its own rules; the comparison is against the unmarked
# exact line. The first three entries are the pre-existing CI
# exceptions, unchanged. The last three are synthetic test
# credentials that the qq-app-secret-assignment rule (new in
# round 3) would otherwise flag in the clean tree.
allowlist=(
  'test/must-fix.test.mjs:  writeFileSync(p, `QQ_APP_ID=${appId}\nQQ_APP@@_SECRET=test-secret-value\n`,'
  'test/must-fix.test.mjs:    author@@_openid: '\''owner-openid-1'\'', content: started.code });'
  'test/must-fix.test.mjs:    owner@@OpenId: '\''owner-openid-1'\'' }));'
  'test/must-fix.test.mjs:    owner@@OpenId: '\''owner-openid-1'\'', appId: '\''123456789'\'' };'
  'test/must-fix.test.mjs:    authorizationId: '\''auth-b3'\'', owner@@OpenId: '\''owner-openid-1'\'','
  'test/must-fix.test.mjs:    authorizationId: '\''auth-b4'\'', owner@@OpenId: '\''owner-openid-1'\'','
  'test/must-fix.test.mjs:      '\''QQ_APP_ID=123456789\nQQ_APP@@_SECRET=synthetic-secret\n'\'','
  'test/must-fix.test.mjs:      author@@_openid: '\''owner-openid-1'\'', content: started.code });'
  'test/must-fix.test.mjs:    carrier0.native_chat.chat@@_id = '\''synthetic-chat-id-1'\'';'
  "runtime/dryrun.mjs:  runDir: opt['run-dir'], owner@@OpenId: 'DRYRUN@@-OWNER',"
)
is_allowlisted() {
  local candidate="$1" entry
  for entry in "${allowlist[@]}"; do
    if [ "${entry//@@/}" = "$candidate" ]; then return 0; fi
  done
  return 1
}

# Rules. The first five preserve the pre-extraction CI patterns;
# qq-app-secret-assignment, access-token-json, email-address and
# private-key close the round-3 gaps (the actual credential and
# output formats in this package). Audit4 I5 adds the actual
# serialized identifier/credential fields of this package:
# OpenID fields (owner_openid and kin, quoted or env form),
# the native chat id field (quoted or bare assignment), the
# secret alias names the transport loader accepts
# (adapter/transport-qq.mjs pick list), JSON secret fields,
# and quoted/short/symbol-bearing values the local credential
# parser (src/credentials.mjs: any non-placeholder value,
# quotes stripped) accepts but the round-3 pattern missed.
# Placeholder/template values
# (<FILL_ME>, ${...}, empty) do not match the credential rules.
# Audit5 minor: the local parser also accepts symbol-start
# values (e.g. QQ_APP_SECRET=!...), so qq-secret-symbol-start
# covers unquoted values whose first char is a symbol
# (excluding < and $ placeholders) with total length >= 8.
# Pattern literals are written so they do not match themselves
# (character classes / escaped anchors break contiguity).
rule_names=(
  home-path
  tmp-mrb-path
  appsecret-assignment
  access-token-assignment
  qqbot-connector-dep
  qq-app-secret-assignment
  access-token-json
  email-address
  private-key
  qq-openid-value
  qq-openid-env
  native-chat-id-value
  qq-secret-alias-assignment
  qq-secret-json-value
  qq-app-secret-value-forms
  qq-secret-symbol-start
)
rule_patterns=(
  '/home/[a-z]'
  '/tmp/mrb[-]'
  'AppSecret[=:] *[A-Za-z0-9]{16,}'
  'access_token[=:] *[A-Za-z0-9]{16,}'
  '@tencent-connect/qqbot-connector": "\^'
  "QQ_APP_SECRET[[:space:]]*=[[:space:]]*[\"']?[A-Za-z0-9][A-Za-z0-9._-]{7,}"
  "\"access_token\"[[:space:]]*:[[:space:]]*\"[^\"<\$][^\"]{7,}\""
  '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
  '-----BEGIN ([A-Z]+ )*PRIVATE KEY-----'
  '(owner_openid|ownerOpenId|candidate_openid|author_openid|user_openid|open_id|openid)["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9_-]{8,}["'"'"']'
  '(^|[^A-Z0-9_])(OWNER_OPENID|OPENID|OPEN_ID)[[:space:]]*=[[:space:]]*["'"'"']?[A-Za-z0-9_-]{8,}'
  'chat_id["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][^"<$ ][^"'"'"']{7,}["'"'"']|chat_id=[A-Za-z0-9][A-Za-z0-9._-]{7,}'
  '(^|[^A-Z0-9_])(QQ_BOT_APP_SECRET|QQBOT_APP_SECRET|QQ_BOT_CLIENT_SECRET|QQ_TESTBOT_APPSECRET|APP_SECRET)[[:space:]]*=[[:space:]]*["'"'"']?[A-Za-z0-9][^[:space:]"'"'"'`\\]{3,}'
  '"(QQ_APP_SECRET|QQ_BOT_APP_SECRET|app_secret|appSecret|clientSecret|client_secret)"[[:space:]]*:[[:space:]]*"[^"<$][^"]{7,}"'
  "QQ_APP_SECRET[[:space:]]*=[[:space:]]*([\"'][^\"'<$ ][^\"']{3,}[\"']|[A-Za-z0-9][^[:space:]\"'\\]{3,})"
  '(QQ_APP_SECRET|QQ_BOT_APP_SECRET|QQBOT_APP_SECRET|QQ_BOT_CLIENT_SECRET|QQ_TESTBOT_APPSECRET|APP_SECRET)[[:space:]]*=[[:space:]]*[^[:space:]"'"'"'<$A-Za-z0-9][^[:space:]"'"'"']{7,}'
)

hits_total=0
exempt_total=0
for i in "${!rule_names[@]}"; do
  status=0
  hits="$(grep -HInE -e "${rule_patterns[$i]}" -- "${files[@]}" 2>/dev/null)" \
    || status=$?
  if [ "$status" -gt 1 ]; then
    echo "SCAN-ERROR rule=${rule_names[$i]} reason=grep-exit-$status"
    exit 2
  fi
  if [ "$status" -eq 1 ]; then continue; fi
  while IFS= read -r hit_line; do
    path="${hit_line%%:*}"
    rest="${hit_line#*:}"
    lineno="${rest%%:*}"
    content="${rest#*:}"
    if is_allowlisted "$path:$content"; then
      exempt_total=$((exempt_total + 1))
      continue
    fi
    echo "HIT $path:$lineno rule=${rule_names[$i]}"
    hits_total=$((hits_total + 1))
  done <<< "$hits"
done

if [ "$hits_total" -gt 0 ]; then
  echo "ci-scan: FAIL hits=$hits_total exempt=$exempt_total files=${#files[@]}"
  exit 1
fi
echo "ci-scan: PASS hits=0 exempt=$exempt_total files=${#files[@]}"
exit 0
