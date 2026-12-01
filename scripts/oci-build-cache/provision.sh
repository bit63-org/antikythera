#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Provisions antikythera's three credentials for the OCI L2 build cache
# (.kiro/specs/build-and-ci/ task 9, design "Caching"): IAM users that
# reach kythira's existing build-cache bucket through the S3 Compatibility
# API, under antikythera's own names so either repository's keys can be
# rotated or revoked without touching the other's.
#
#   antikythera-build-cache-rw  pushes to main (read, create, overwrite)
#   antikythera-build-cache-pr  same-repository pull requests (read, create;
#                               never overwrite, so a PR cannot replace an
#                               entry main wrote)
#   antikythera-build-cache-ro  everything else (read)
#
# The two repositories share the bucket on purpose: sccache keys cover the
# full compile (compiler, flags, preprocessed source), so identical results
# are reused and different ones cannot collide.
#
# THE BUCKET IS KYTHIRA'S. This script never creates it, moves it or sets
# its lifecycle rules; kythira's scripts/oci-build-cache/provision.sh owns
# all three, including the service-principal statement expiry needs. It
# refuses to run if the bucket is missing.
#
# DRY RUN IS THE DEFAULT. Nothing is created without --apply, and every
# action is printed in the order it would run.
#
# IDEMPOTENT. Re-running creates only what is missing and mints a key only
# for a user that holds none (or one --rotate names). OCI returns a
# customer secret key exactly once, at creation.
#
# KEYS NEVER REACH A TERMINAL OR A DISK. With --set-secrets each new key goes
# straight from the OCI CLI's output into `gh secret set` on stdin: the pr
# and ro keys as repository secrets, the rw key as a secret of the
# main-only build-cache-write environment (created if missing), so no pull
# request's workflow can read it. Without --set-secrets a new key is NOT
# minted, since there would be nowhere safe to put it.
#
# OBJECT_DELETE IS GRANTED TO NOBODY here; kythira's lifecycle rules expire
# objects.
#
# Usage:
#   provision.sh [--apply] [--set-secrets] [--rotate rw|ro|pr|all]
#                [--repo OWNER/NAME] [--bucket NAME] [--compartment-id OCID]
#                [--region REGION] [--tenancy-id OCID] [--email ADDRESS]
#                [--update-policy]
#
#   --apply           create what is missing; without it, print the plan
#   --set-secrets     mint keys and store them with gh (needs --apply and a
#                     gh login that may administer the repository)
#   --rotate WHICH    replace that user's key (implies --apply --set-secrets)
#   --repo            default: bit63-org/antikythera
#   --bucket          default: kythira-build-cache
#   --compartment-id  default: $OCI_CI_COMPARTMENT_ID
#   --region          default: $OCI_CI_REGION
#   --tenancy-id      default: derived by walking up from the compartment
#   --email           primary email for the service users; default: the
#                     OCI CLI user's own address
#   --update-policy   replace an existing policy's statements
#
# Requires the OCI CLI (authenticated as a principal that can manage IAM
# users, groups and policies), jq, and for --set-secrets the GitHub CLI.
# Operator work, run by hand; CI never runs it.

set -euo pipefail

REPO="bit63-org/antikythera"
BUCKET="kythira-build-cache"
COMPARTMENT_ID="${OCI_CI_COMPARTMENT_ID:-}"
REGION="${OCI_CI_REGION:-}"
TENANCY_ID=""
EMAIL=""
APPLY=0
SET_SECRETS=0
UPDATE_POLICY=0
ROTATE=""

PREFIX="antikythera-build-cache"
GROUP_NAME="$PREFIX"
RW_USER="${PREFIX}-rw"
RO_USER="${PREFIX}-ro"
PR_USER="${PREFIX}-pr"
POLICY_NAME="${PREFIX}-access"
WRITE_ENV="build-cache-write"
TAGS='{"antikythera-spec":"build-and-ci"}'

usage() {
    # The leading comment block, matched on content (never a line range,
    # which breaks when the licence header changes length).
    awk '
        NR==1 && /^#!/                  { next }
        /^# *Copyright \(c\)/           { next }
        /^# *SPDX-License-Identifier:/  { next }
        /^#/    { line = $0; sub(/^# ?/, "", line); print line; started = 1; next }
        /^[[:space:]]*$/ { if (started) print ""; next }
        { exit }
    ' "${BASH_SOURCE[0]}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply)          APPLY=1; shift ;;
        --set-secrets)    SET_SECRETS=1; shift ;;
        --rotate)         ROTATE="${2:?--rotate needs rw, ro, pr or all}"; APPLY=1; SET_SECRETS=1; shift 2 ;;
        --repo)           REPO="${2:?--repo needs OWNER/NAME}"; shift 2 ;;
        --bucket)         BUCKET="${2:?--bucket needs a name}"; shift 2 ;;
        --compartment-id) COMPARTMENT_ID="${2:?--compartment-id needs an OCID}"; shift 2 ;;
        --region)         REGION="${2:?--region needs a region}"; shift 2 ;;
        --tenancy-id)     TENANCY_ID="${2:?--tenancy-id needs an OCID}"; shift 2 ;;
        --email)          EMAIL="${2:?--email needs an address}"; shift 2 ;;
        --update-policy)  UPDATE_POLICY=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

case "$ROTATE" in ""|rw|ro|pr|all) ;; *) echo "--rotate takes rw, ro, pr or all" >&2; exit 2 ;; esac
if [ "$SET_SECRETS" -eq 1 ] && [ "$APPLY" -eq 0 ]; then
    echo "error: --set-secrets needs --apply" >&2
    exit 2
fi

command -v oci >/dev/null 2>&1 || { echo "error: the OCI CLI is not on PATH" >&2; exit 1; }
command -v jq  >/dev/null 2>&1 || { echo "error: jq is not on PATH" >&2; exit 1; }
if [ "$SET_SECRETS" -eq 1 ]; then
    command -v gh >/dev/null 2>&1 || { echo "error: the GitHub CLI is not on PATH" >&2; exit 1; }
    gh auth status >/dev/null 2>&1 || { echo "error: gh is not logged in" >&2; exit 1; }
fi
[ -n "$COMPARTMENT_ID" ] || { echo "error: --compartment-id or \$OCI_CI_COMPARTMENT_ID is required" >&2; exit 2; }
[ -n "$REGION" ]         || { echo "error: --region or \$OCI_CI_REGION is required" >&2; exit 2; }

if [ "$APPLY" -eq 0 ]; then
    echo "DRY RUN — nothing will be created. Re-run with --apply to act."
else
    echo "APPLYING — creating what is missing"
fi
echo

# Every mutation goes through here, so the dry run cannot drift from --apply.
act() {
    if [ "$APPLY" -eq 0 ]; then
        printf '  would run: '; printf '%q ' "$@"; printf '\n'
        return 0
    fi
    "$@" </dev/null >/dev/null
}

# An OCI list that matches nothing prints nothing and exits 0, so a bare
# `$(...)` count reads "" and `[ "$n" != 0 ]` is then true. Always a number.
count_of() {
    local out
    out=$("$@" --raw-output 2>/dev/null </dev/null || echo 0)
    case "$out" in ""|null) out=0 ;; esac
    printf '%s' "$out"
}

# stdin closed: an unconfigured CLI prompts instead of failing.
ns_rc=0
NAMESPACE=$(oci os ns get --query data --raw-output 2>&1 </dev/null) || ns_rc=$?
if [ "$ns_rc" -ne 0 ] || [ -z "$NAMESPACE" ]; then
    echo "error: the OCI CLI could not reach the tenancy:" >&2
    printf '%s\n' "${NAMESPACE:-(no output)}" | sed 's/^/  /' >&2
    exit 1
fi
echo "Object Storage namespace: $NAMESPACE"

# The S3 Compatibility API sees buckets in one compartment only; the
# bucket, and so the policy, live there (kythira's provision.sh explains).
S3_COMPARTMENT=$(oci os ns get-metadata --namespace "$NAMESPACE" \
                     --query 'data."default-s3-compartment-id"' --raw-output 2>/dev/null </dev/null || echo "")
if [ -z "$S3_COMPARTMENT" ] || [ "$S3_COMPARTMENT" = "null" ]; then
    echo "error: could not read the namespace's default S3 compartment" >&2
    exit 1
fi

if [ -z "$TENANCY_ID" ]; then
    parent="$COMPARTMENT_ID"
    while :; do
        next=$(oci iam compartment get --compartment-id "$parent" \
                   --query 'data."compartment-id"' --raw-output 2>/dev/null </dev/null || echo "")
        if [ -z "$next" ] || [ "$next" = "null" ]; then
            break
        fi
        parent="$next"
    done
    TENANCY_ID="$parent"
fi

if [ -z "$EMAIL" ]; then
    profile="${OCI_CLI_PROFILE:-DEFAULT}"
    caller=$(awk -v p="[$profile]" '
        $0 == p { inprofile = 1; next }
        /^\[/    { inprofile = 0 }
        inprofile && /^user[[:space:]]*=/ { sub(/^user[[:space:]]*=[[:space:]]*/, ""); print; exit }
    ' "${OCI_CLI_CONFIG_FILE:-$HOME/.oci/config}" 2>/dev/null || echo "")
    if [ -n "$caller" ]; then
        EMAIL=$(oci iam user get --user-id "$caller" --query 'data.email' \
                    --raw-output 2>/dev/null </dev/null || echo "")
        [ "$EMAIL" = "null" ] && EMAIL=""
    fi
fi
if [ -z "$EMAIL" ]; then
    echo "error: no primary email for the service users; pass --email" >&2
    exit 2
fi

echo "1. Bucket $BUCKET (kythira's; checked, never changed)"
current=$(oci os bucket get --bucket-name "$BUCKET" \
              --query 'data."compartment-id"' --raw-output 2>/dev/null </dev/null || echo "")
if [ -z "$current" ] || [ "$current" = "null" ]; then
    echo "error: bucket $BUCKET does not exist; run kythira's scripts/oci-build-cache/provision.sh first" >&2
    exit 1
fi
if [ "$current" != "$S3_COMPARTMENT" ]; then
    echo "error: bucket $BUCKET is not in the S3-compatibility compartment; kythira's provision.sh fixes that" >&2
    exit 1
fi
echo "  exists, in the S3-compatibility compartment"
echo

echo "2. Group $GROUP_NAME, the three users and their role groups"
id_of() {   # $1 = group|user, $2 = name
    local out
    out=$(oci iam "$1" list --compartment-id "$TENANCY_ID" --name "$2" \
              --query 'data[0].id' --raw-output 2>/dev/null </dev/null || echo "")
    [ "$out" = "null" ] && out=""
    printf '%s' "$out"
}
ensure_group() {   # $1 = name, $2 = description; prints the id (empty on a dry run)
    local gid
    gid=$(id_of group "$1")
    if [ -n "$gid" ]; then
        echo "  group exists: $1" >&2
    else
        act oci iam group create --compartment-id "$TENANCY_ID" --name "$1" \
            --description "$2" --freeform-tags "$TAGS" >&2
        [ "$APPLY" -eq 1 ] && gid=$(id_of group "$1")
    fi
    printf '%s' "$gid"
}
group_id=$(ensure_group "$GROUP_NAME" "Reaches the ${BUCKET} build cache for antikythera")
for user in "$RW_USER" "$RO_USER" "$PR_USER"; do
    uid=$(id_of user "$user")
    if [ -n "$uid" ]; then
        echo "  user exists: $user"
    else
        act oci iam user create --compartment-id "$TENANCY_ID" --name "$user" \
            --description "antikythera build cache: ${user##*-} access to $BUCKET" \
            --email "$EMAIL" --freeform-tags "$TAGS"
        [ "$APPLY" -eq 1 ] && uid=$(id_of user "$user")
    fi
    # OCI policy statements have no `user` subject: one group per role.
    role_gid=$(ensure_group "$user" "Holds ${user}; policy subjects must be groups")
    for gname_gid in "${GROUP_NAME}:${group_id}" "${user}:${role_gid}"; do
        gname="${gname_gid%%:*}"; gid="${gname_gid#*:}"
        if [ -z "$uid" ] || [ -z "$gid" ]; then
            echo "  would add $user to $gname"
            continue
        fi
        member=$(count_of oci iam group list-users --group-id "$gid" \
                     --query "length(data[?id=='$uid'])")
        if [ "$member" != "0" ]; then
            echo "  $user is already in $gname"
        else
            act oci iam group add-user --group-id "$gid" --user-id "$uid"
        fi
    done
done
echo

# The same statements as kythira's users, under antikythera's groups. The
# pr group may overwrite exactly sccache's probe object: sccache rewrites it
# on every server start and treats a refusal as a read-only cache.
echo "3. Policy $POLICY_NAME"
if [ "$S3_COMPARTMENT" = "$TENANCY_ID" ]; then
    SCOPE="in tenancy"
else
    SCOPE="in compartment id ${S3_COMPARTMENT}"
fi
STATEMENTS=$(cat <<POLICY
Allow group ${GROUP_NAME} to read buckets ${SCOPE} where target.bucket.name = '${BUCKET}'
Allow group ${RW_USER} to manage objects ${SCOPE} where all { target.bucket.name = '${BUCKET}', any { request.permission = 'OBJECT_READ', request.permission = 'OBJECT_INSPECT', request.permission = 'OBJECT_CREATE', request.permission = 'OBJECT_OVERWRITE' } }
Allow group ${RO_USER} to read objects ${SCOPE} where target.bucket.name = '${BUCKET}'
Allow group ${PR_USER} to manage objects ${SCOPE} where all { target.bucket.name = '${BUCKET}', any { request.permission = 'OBJECT_READ', request.permission = 'OBJECT_INSPECT', request.permission = 'OBJECT_CREATE' } }
Allow group ${PR_USER} to manage objects ${SCOPE} where all { target.bucket.name = '${BUCKET}', target.object.name = 'sccache/.sccache_check', request.permission = 'OBJECT_OVERWRITE' }
POLICY
)
printf '%s\n' "$STATEMENTS" | sed 's/^/  /'
statements_file=$(mktemp)
trap 'rm -f "$statements_file"' EXIT
printf '%s\n' "$STATEMENTS" | jq -R . | jq -s . > "$statements_file"
policy_id=$(oci iam policy list --compartment-id "$S3_COMPARTMENT" --name "$POLICY_NAME" \
                --query 'data[0].id' --raw-output 2>/dev/null </dev/null || echo "")
[ "$policy_id" = "null" ] && policy_id=""
if [ -n "$policy_id" ] && [ "$UPDATE_POLICY" -eq 1 ]; then
    act oci iam policy update --policy-id "$policy_id" \
        --statements "file://$statements_file" --version-date "" --force
elif [ -n "$policy_id" ]; then
    echo "  policy exists; not updated (pass --update-policy to replace its statements)"
else
    act oci iam policy create --compartment-id "$S3_COMPARTMENT" --name "$POLICY_NAME" \
        --description "antikythera build cache access, .kiro/specs/build-and-ci/ task 9" \
        --statements "file://$statements_file" --freeform-tags "$TAGS"
fi
echo

echo "4. Customer secret keys"
if [ "$SET_SECRETS" -eq 1 ]; then
    # The rw key's environment: deployments from main only. PUT creates or
    # replaces it with exactly that rule.
    if ! printf '%s' '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' |
            gh api -X PUT "repos/${REPO}/environments/${WRITE_ENV}" --input - >/dev/null; then
        echo "error: could not create the ${WRITE_ENV} environment on ${REPO}" >&2
        exit 1
    fi
    existing_policy=$(gh api "repos/${REPO}/environments/${WRITE_ENV}/deployment-branch-policies" \
                          --jq '[.branch_policies[] | select(.name == "main")] | length' 2>/dev/null || echo 0)
    if [ "$existing_policy" = "0" ]; then
        gh api -X POST "repos/${REPO}/environments/${WRITE_ENV}/deployment-branch-policies" \
            -f name=main -f type=branch >/dev/null
    fi
    echo "  environment ${WRITE_ENV}: main only"
fi
mint_key() {   # $1 = user, $2 = rw|ro|pr
    local user="$1" which="$2" uid existing rotating=0 out key_id
    uid=$(id_of user "$user")
    if [ -z "$uid" ]; then
        echo "  $user does not exist yet (dry run?): no key"
        return 0
    fi
    existing=$(count_of oci iam customer-secret-key list --user-id "$uid" --query 'length(data)')
    case "$ROTATE" in all|"$which") rotating=1 ;; esac
    if [ "$existing" != "0" ] && [ "$rotating" -eq 0 ]; then
        echo "  $user already holds $existing key(s); not minting (--rotate $which replaces it)"
        return 0
    fi
    if [ "$SET_SECRETS" -eq 0 ]; then
        echo "  would mint a key for $user (needs --set-secrets: nowhere safe to put it otherwise)"
        return 0
    fi
    local env_args=()
    [ "$which" = "rw" ] && env_args=(--env "$WRITE_ENV")
    local name="OCI_BUILD_CACHE_${which^^}"
    # The secret goes from OCI's answer to gh on stdin: never printed,
    # never written to a file, and dropped from memory once stored.
    out=$(oci iam customer-secret-key create --user-id "$uid" \
              --display-name "${PREFIX}-$(date -u +%Y%m%d)" </dev/null)
    key_id=$(printf '%s' "$out" | jq -r '.data.id')
    printf '%s' "$key_id" | gh secret set "${name}_ACCESS_KEY_ID" --repo "$REPO" "${env_args[@]}"
    printf '%s' "$out" | jq -j '.data.key' |
        gh secret set "${name}_SECRET_ACCESS_KEY" --repo "$REPO" "${env_args[@]}"
    out=""
    echo "  $user: new key stored as ${name}_ACCESS_KEY_ID / ${name}_SECRET_ACCESS_KEY${env_args[*]:+ (environment ${WRITE_ENV})}"
    if [ "$rotating" -eq 1 ] && [ "$existing" != "0" ]; then
        # Old keys go only after the new one is stored.
        local old k
        old=$(oci iam customer-secret-key list --user-id "$uid" \
                  --query "data[?id!='$key_id'].id" --raw-output </dev/null | jq -r '.[]?' 2>/dev/null || true)
        for k in $old; do
            oci iam customer-secret-key delete --user-id "$uid" --customer-secret-key-id "$k" --force </dev/null
            echo "  deleted rotated-out key $k"
        done
    fi
}
mint_key "$RW_USER" rw
mint_key "$RO_USER" ro
mint_key "$PR_USER" pr
echo

echo "5. Repository variables"
if [ "$SET_SECRETS" -eq 1 ]; then
    gh variable set OCI_BUILD_CACHE_BUCKET --repo "$REPO" --body "$BUCKET"
    gh variable set OCI_BUILD_CACHE_NAMESPACE --repo "$REPO" --body "$NAMESPACE"
    gh variable set OCI_CI_REGION --repo "$REPO" --body "$REGION"
    echo "  set OCI_BUILD_CACHE_BUCKET, OCI_BUILD_CACHE_NAMESPACE and OCI_CI_REGION on $REPO"
else
    echo "  would set OCI_BUILD_CACHE_BUCKET=$BUCKET, OCI_BUILD_CACHE_NAMESPACE=$NAMESPACE, OCI_CI_REGION=$REGION"
fi
echo
if [ "$APPLY" -eq 0 ]; then
    echo "Dry run complete. Nothing was created."
else
    echo "Done."
fi
