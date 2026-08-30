#!/usr/bin/env bash
# Personal R2 credential-rotation sandbox.
#
# Run this only from the companion manually-dispatched GitHub Actions workflow.
# It never schedules itself and contains no account, repository, bucket, or
# credential values. All names are supplied as GitHub Actions secrets/vars.

set -euo pipefail

readonly CF_API_BASE='https://api.cloudflare.com/client/v4'
readonly R2_IAM_PROPAGATION_ATTEMPTS=13
readonly R2_IAM_PROPAGATION_RETRY_SECONDS=5
readonly TOKEN_TTL_HOURS="${R2_SANDBOX_TOKEN_TTL_HOURS:-3}"

TEST_OBJECTS=()
TEST_ACCESS_KEY_ID=''
TEST_SECRET_ACCESS_KEY=''
rotation_token_id=''
rotation_token_name=''
retain_rotation_token=false
cleanup_failed=false

notice() {
  printf '::notice::%s\n' "$*"
}

warning() {
  printf '::warning::%s\n' "$*" >&2
}

error() {
  printf '::error::%s\n' "$*" >&2
}

mask() {
  [ -n "${1:-}" ] && printf '::add-mask::%s\n' "$1"
}

require_env() {
  local name=$1

  if [ -z "${!name:-}" ]; then
    error "$name is not configured"
    exit 1
  fi
}

require_tools() {
  local tool

  for tool in aws curl diff gh jq mktemp sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || {
      error "Required command is unavailable: $tool"
      exit 1
    }
  done
}

r2_s3_with_retry() {
  local operation=$1
  local key_id=$2
  local access_key=$3
  local attempt output
  shift 3

  for ((attempt = 1; attempt <= R2_IAM_PROPAGATION_ATTEMPTS; attempt++)); do
    if output=$(AWS_ACCESS_KEY_ID="$key_id" \
      AWS_SECRET_ACCESS_KEY="$access_key" \
      AWS_DEFAULT_REGION=auto \
      AWS_REGION=auto \
      AWS_EC2_METADATA_DISABLED=true \
      AWS_REQUEST_CHECKSUM_CALCULATION=when_required \
      AWS_RESPONSE_CHECKSUM_VALIDATION=when_required \
      aws "$@" 2>&1); then
      [ -z "$output" ] || printf '%s\n' "$output"
      return 0
    fi

    if [[ "$output" != *Unauthorized* && \
          "$output" != *AccessDenied* && \
          "$output" != *InvalidAccessKeyId* ]]; then
      printf '%s\n' "$output" >&2
      return 1
    fi

    if [ "$attempt" -eq "$R2_IAM_PROPAGATION_ATTEMPTS" ]; then
      printf '%s\n' "$output" >&2
      return 1
    fi

    warning "$operation is waiting for R2 IAM propagation ($attempt/$R2_IAM_PROPAGATION_ATTEMPTS)."
    sleep "$R2_IAM_PROPAGATION_RETRY_SECONDS"
  done
}

cloudflare_api() {
  local method=$1
  local path=$2
  local body=${3:-}
  local response
  local -a curl_args

  response=$(mktemp)

  curl_args=(
    --silent
    --show-error
    --fail-with-body
    --connect-timeout 10
    --max-time 30
    --request "$method"
    --header "Authorization: Bearer $CF_SANDBOX_R2_TOKEN_MINTER"
    --output "$response"
  )

  # Creating an API token is deliberately not retried: a timeout could still
  # mean Cloudflare accepted it. GET and DELETE are safe to retry.
  if [ "$method" = GET ] || [ "$method" = DELETE ]; then
    curl_args+=(--retry 3 --retry-all-errors --retry-delay 1)
  fi

  if [ -n "$body" ]; then
    curl_args+=(--header 'Content-Type: application/json' --data "$body")
  fi

  curl_args+=("$CF_API_BASE/accounts/$CF_SANDBOX_R2_ACCOUNT_ID$path")

  if ! curl "${curl_args[@]}"; then
    error "Cloudflare API $method $path failed"

    jq -c \
      '{errors: [(.errors // [])[]? | {code, message}]}' \
      "$response" >&2 || true

    rm -f "$response"
    return 1
  fi

  if ! jq -e '.success == true' "$response" >/dev/null; then
    error "Cloudflare API $method $path returned an unsuccessful response"

    jq -c \
      '{errors: [(.errors // [])[]? | {code, message}]}' \
      "$response" >&2 || true

    rm -f "$response"
    return 1
  fi

  cat "$response"
  rm -f "$response"
}

permission_group_id() {
  local permission_name=$1
  local encoded_name
  local response

  encoded_name=$(
    jq -nr \
      --arg value "$permission_name" \
      '$value | @uri'
  )

  response=$(
    cloudflare_api GET \
      "/tokens/permission_groups?name=$encoded_name&scope=com.cloudflare.edge.r2.bucket"
  )

  jq -er \
    --arg name "$permission_name" \
    '
    [
      .result[]
      | select(
          .name == $name
          and
          (
            (.scopes // [])
            | index("com.cloudflare.edge.r2.bucket") != null
          )
        )
    ]
    |
    if length == 1
    then .[0].id
    else error("permission group not found exactly once")
    end
    ' \
    <<<"$response"
}

write_repository_secret() {
  local name=$1
  local value=$2
  local attempt

  for attempt in 1 2 3; do
    if printf '%s' "$value" |
      gh secret set \
        "$name" \
        --repo "$GITHUB_REPOSITORY"
    then
      notice "Updated sandbox repository secret $name."
      return 0
    fi

    warning \
      "Updating sandbox repository secret $name failed (attempt $attempt of 3)."

    sleep "$attempt"
  done

  return 1
}

assert_secret_names_absent() {
  local expected_name
  local names

  names=$(
    gh secret list \
      --repo "$GITHUB_REPOSITORY" \
      --limit 1000 |
      awk '{print $1}'
  )

  for expected_name in "$@"; do
    if grep -Fxq "$expected_name" <<<"$names"; then
      error \
        "Refusing bootstrap because sandbox secret $expected_name already exists. Remove the prior sandbox pair first."
      exit 1
    fi
  done
}

save_current_pair_for_rollback() {
  local previous_pair

  previous_pair=$(
    jq -cn \
      --arg key_id "$CURRENT_R2_KEY_ID" \
      --arg access_key "$CURRENT_R2_ACCESS_KEY" \
      '{
        key_id: $key_id,
        access_key: $access_key
      }'
  )

  mask "$previous_pair"

  write_repository_secret \
    "$R2_PREVIOUS_CREDENTIALS_SECRET" \
    "$previous_pair"
}

write_bootstrap_pair() {
  local next_key_id=$1
  local next_access_key=$2

  # Bootstrap only runs when the three scope-specific sandbox secret names
  # are absent, so it cannot overwrite a pre-existing pair.
  if ! write_repository_secret \
    "$R2_LIVE_KEY_ID_SECRET" \
    "$next_key_id"
  then
    return 1
  fi

  write_repository_secret \
    "$R2_LIVE_ACCESS_KEY_SECRET" \
    "$next_access_key"
}

write_live_pair() {
  local next_key_id=$1
  local next_access_key=$2

  local key_id_updated=false
  local access_key_updated=false
  local restored_key_id=false
  local restored_access_key=false

  # CURRENT_R2_* is the known working pair loaded at the start of this run.
  # Restore both values after any ambiguous write so a partial HTTP failure
  # cannot leave a mixed credential pair behind.

  if write_repository_secret \
    "$R2_LIVE_KEY_ID_SECRET" \
    "$next_key_id"
  then
    key_id_updated=true
  fi

  if write_repository_secret \
    "$R2_LIVE_ACCESS_KEY_SECRET" \
    "$next_access_key"
  then
    access_key_updated=true
  fi

  if [ "$key_id_updated" = true ] &&
     [ "$access_key_updated" = true ]; then
    return 0
  fi

  error \
    'A live sandbox credential update was incomplete or ambiguous; restoring the complete prior pair.'

  if write_repository_secret \
    "$R2_LIVE_KEY_ID_SECRET" \
    "$CURRENT_R2_KEY_ID"
  then
    restored_key_id=true
  fi

  if write_repository_secret \
    "$R2_LIVE_ACCESS_KEY_SECRET" \
    "$CURRENT_R2_ACCESS_KEY"
  then
    restored_access_key=true
  fi

  if [ "$restored_key_id" = true ] &&
     [ "$restored_access_key" = true ]; then

    retain_rotation_token=false

    error \
      'The complete prior sandbox pair was restored.'

  else

    error \
      "Could not restore the complete pair. The saved predecessor is $R2_PREVIOUS_CREDENTIALS_SECRET."

  fi

  return 1
}

verify_target() {
  local target=$1
  local key_id=$2
  local access_key=$3

  local target_name
  local bucket
  local public_url

  local source_file
  local readback_file
  local public_file
  local test_key
  local marker
  local http_code
  local attempt

  IFS='|' read -r \
    target_name \
    bucket \
    public_url \
    <<<"$target"

  marker="${GITHUB_RUN_ID:-manual}-${GITHUB_RUN_ATTEMPT:-1}-$(date -u '+%s')"

  test_key="verify/personal-r2-rotation-${R2_SANDBOX_MODE}-${R2_SANDBOX_SCOPE}-${target_name}-${marker}.txt"

  source_file=$(mktemp)
  readback_file=$(mktemp)
  public_file=$(mktemp)

  printf \
    'Personal R2 credential verification for %s at %s\n' \
    "$target_name" \
    "$(date -u '+%FT%TZ')" \
    >"$source_file"

  # Register before uploading so cleanup also handles a partly successful PUT.
  TEST_OBJECTS+=(
    "$bucket|$test_key"
  )

  r2_s3_with_retry \
    'S3 PUT' \
    "$key_id" \
    "$access_key" \
    s3 cp \
      "$source_file" \
      "s3://$bucket/$test_key" \
      --endpoint-url "$R2_ENDPOINT" \
      --content-type text/plain

  r2_s3_with_retry \
    'S3 GET' \
    "$key_id" \
    "$access_key" \
    s3 cp \
      "s3://$bucket/$test_key" \
      "$readback_file" \
      --endpoint-url "$R2_ENDPOINT"

  diff \
    "$source_file" \
    "$readback_file"

  if [ -n "$public_url" ]; then
    http_code=000

    for attempt in 1 2 3 4 5 6 7 8 9 10; do
      http_code=$(
        curl \
          --silent \
          --show-error \
          --connect-timeout 10 \
          --max-time 30 \
          --output "$public_file" \
          --write-out '%{http_code}' \
          "$public_url/$test_key?r2-rotation=$marker-$attempt" \
          || true
      )

      [ "$http_code" = 200 ] && break
      sleep 2
    done

    if [ "$http_code" != 200 ]; then
      error \
        "Public read for $target_name returned HTTP $http_code"
      return 1
    fi

    diff \
      "$source_file" \
      "$public_file"

    notice \
      "$target_name passed S3 PUT/GET and public GET."

  else

    notice \
      "$target_name passed S3 PUT/GET. Public GET was skipped because no public URL variable is configured."

  fi

  rm -f \
    "$source_file" \
    "$readback_file" \
    "$public_file"
}

verify_targets() {
  local key_id=$1
  local access_key=$2
  local target

  TEST_ACCESS_KEY_ID=$key_id
  TEST_SECRET_ACCESS_KEY=$access_key

  for target in "${R2_TARGETS[@]}"; do
    verify_target \
      "$target" \
      "$key_id" \
      "$access_key"
  done
}

mint_rotation_pair() {
  local expires_on
  local targets_json
  local resources
  local payload
  local created
  local token_value

  local read_permission_id
  local write_permission_id

  read_permission_id=$(
    permission_group_id \
      'Workers R2 Storage Bucket Item Read'
  )

  write_permission_id=$(
    permission_group_id \
      'Workers R2 Storage Bucket Item Write'
  )

  targets_json=$(
    printf '%s\n' "${R2_TARGETS[@]}" |
      jq -R \
        'split("|") | {bucket: .[1]}' |
      jq -s '.'
  )

  resources=$(
    jq -cn \
      --arg account "$CF_SANDBOX_R2_ACCOUNT_ID" \
      --argjson targets "$targets_json" \
      '
      reduce $targets[] as $target (
        {};
        .[
          "com.cloudflare.edge.r2.bucket."
          + $account
          + "_default_"
          + $target.bucket
        ] = "*"
      )
      '
  )

  expires_on=$(
    date \
      -u \
      -d "+${TOKEN_TTL_HOURS} hours" \
      '+%Y-%m-%dT%H:%M:%SZ'
  )

  rotation_token_name="personal-r2-sandbox-${R2_SANDBOX_SCOPE}-${R2_SANDBOX_MODE}-${GITHUB_RUN_ID:-manual}-$(date -u '+%Y%m%dT%H%M%SZ')"

  payload=$(
    jq -cn \
      --arg name "$rotation_token_name" \
      --arg expires_on "$expires_on" \
      --arg read "$read_permission_id" \
      --arg write "$write_permission_id" \
      --argjson resources "$resources" \
      '{
        name: $name,
        expires_on: $expires_on,
        policies: [
          {
            effect: "allow",
            permission_groups: [
              {
                id: $read
              },
              {
                id: $write
              }
            ],
            resources: $resources
          }
        ]
      }'
  )

  created=$(
    cloudflare_api \
      POST \
      '/tokens' \
      "$payload"
  )

  rotation_token_id=$(
    jq -er \
      '.result.id | strings | select(length > 0)' \
      <<<"$created"
  )

  token_value=$(
    jq -er \
      '.result.value | strings | select(length > 0)' \
      <<<"$created"
  )

  TEST_ACCESS_KEY_ID=$rotation_token_id

  TEST_SECRET_ACCESS_KEY=$(
    printf '%s' "$token_value" |
      sha256sum |
      awk '{print $1}'
  )

  mask "$rotation_token_id"
  mask "$token_value"
  mask "$TEST_SECRET_ACCESS_KEY"

  unset token_value

  notice \
    "Minted a temporary $R2_SANDBOX_SCOPE R2 credential."
}

cleanup() {
  local exit_code=$?

  local object
  local bucket
  local key

  set +e

  if [ "${#TEST_OBJECTS[@]}" -gt 0 ] &&
     [ -n "$TEST_ACCESS_KEY_ID" ] &&
     [ -n "$TEST_SECRET_ACCESS_KEY" ]; then

    for object in "${TEST_OBJECTS[@]}"; do
      IFS='|' read -r \
        bucket \
        key \
        <<<"$object"

      if ! AWS_ACCESS_KEY_ID="$TEST_ACCESS_KEY_ID" \
        AWS_SECRET_ACCESS_KEY="$TEST_SECRET_ACCESS_KEY" \
        AWS_DEFAULT_REGION=auto \
        AWS_REGION=auto \
        AWS_EC2_METADATA_DISABLED=true \
        AWS_REQUEST_CHECKSUM_CALCULATION=when_required \
        AWS_RESPONSE_CHECKSUM_VALIDATION=when_required \
        aws s3 rm \
          "s3://$bucket/$key" \
          --endpoint-url "$R2_ENDPOINT" \
          >/dev/null 2>&1
      then
        cleanup_failed=true

        warning \
          "Could not remove $bucket/$key. Delete that exact sandbox object manually."
      fi
    done
  fi

  # Canary pairs are never written to GitHub secrets. Bootstrap/promote pairs
  # are retained because a GitHub secret write may already have succeeded.
  if {
    [ "${R2_SANDBOX_MODE:-}" = canary ] ||
    [ "${R2_SANDBOX_MODE:-}" = bootstrap ] ||
    [ "${R2_SANDBOX_MODE:-}" = promote ]
  } &&
    [ -n "$rotation_token_id" ] &&
    [ "$retain_rotation_token" != true ]
  then

    if ! cloudflare_api \
      DELETE \
      "/tokens/$rotation_token_id" \
      >/dev/null
    then
      cleanup_failed=true

      warning \
        "Could not revoke temporary token $rotation_token_name. Revoke it manually if it remains active."
    fi
  fi

  if [ "$exit_code" -eq 0 ] &&
     [ "$cleanup_failed" = true ]; then

    error \
      'The requested operation completed, but sandbox cleanup needs manual follow-up.'

    exit 1
  fi

  exit "$exit_code"
}

install_cleanup_traps() {
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

require_env R2_SANDBOX_MODE
require_env R2_SANDBOX_SCOPE
require_env CF_SANDBOX_R2_ACCOUNT_ID

require_tools

case "$TOKEN_TTL_HOURS" in
  ''|*[!0-9]*)
    error \
      'R2_SANDBOX_TOKEN_TTL_HOURS must be a positive whole number'
    exit 1
    ;;
esac

if [ "$TOKEN_TTL_HOURS" -lt 1 ]; then
  error \
    'R2_SANDBOX_TOKEN_TTL_HOURS must be at least 1'
  exit 1
fi

case "$R2_SANDBOX_MODE" in
  bootstrap|dry-run|canary|verify-live|promote|rollback)
    ;;
  *)
    error \
      'R2_SANDBOX_MODE must be bootstrap, dry-run, canary, verify-live, promote, or rollback'
    exit 1
    ;;
esac

case "$R2_SANDBOX_SCOPE" in
  devel)
    require_env R2_SANDBOX_DEVEL_BUCKET

    R2_LIVE_KEY_ID_SECRET=SANDBOX_R2_NONPROD_KEY_ID
    R2_LIVE_ACCESS_KEY_SECRET=SANDBOX_R2_NONPROD_ACCESS_KEY
    R2_PREVIOUS_CREDENTIALS_SECRET=SANDBOX_R2_NONPROD_PREVIOUS_CREDENTIALS

    R2_TARGETS=(
      "devel|$R2_SANDBOX_DEVEL_BUCKET|${R2_SANDBOX_DEVEL_PUBLIC_URL:-}"
    )
    ;;

  staging)
    require_env R2_SANDBOX_STAGE_BUCKET

    R2_LIVE_KEY_ID_SECRET=SANDBOX_R2_NONPROD_KEY_ID
    R2_LIVE_ACCESS_KEY_SECRET=SANDBOX_R2_NONPROD_ACCESS_KEY
    R2_PREVIOUS_CREDENTIALS_SECRET=SANDBOX_R2_NONPROD_PREVIOUS_CREDENTIALS

    R2_TARGETS=(
      "staging|$R2_SANDBOX_STAGE_BUCKET|${R2_SANDBOX_STAGE_PUBLIC_URL:-}"
    )
    ;;

  nonprod)
    require_env R2_SANDBOX_DEVEL_BUCKET
    require_env R2_SANDBOX_STAGE_BUCKET

    R2_LIVE_KEY_ID_SECRET=SANDBOX_R2_NONPROD_KEY_ID
    R2_LIVE_ACCESS_KEY_SECRET=SANDBOX_R2_NONPROD_ACCESS_KEY
    R2_PREVIOUS_CREDENTIALS_SECRET=SANDBOX_R2_NONPROD_PREVIOUS_CREDENTIALS

    R2_TARGETS=(
      "devel|$R2_SANDBOX_DEVEL_BUCKET|${R2_SANDBOX_DEVEL_PUBLIC_URL:-}"
      "staging|$R2_SANDBOX_STAGE_BUCKET|${R2_SANDBOX_STAGE_PUBLIC_URL:-}"
    )
    ;;

  production)
    require_env R2_SANDBOX_PROD_BUCKET

    R2_LIVE_KEY_ID_SECRET=SANDBOX_R2_PROD_KEY_ID
    R2_LIVE_ACCESS_KEY_SECRET=SANDBOX_R2_PROD_ACCESS_KEY
    R2_PREVIOUS_CREDENTIALS_SECRET=SANDBOX_R2_PROD_PREVIOUS_CREDENTIALS

    R2_TARGETS=(
      "production|$R2_SANDBOX_PROD_BUCKET|${R2_SANDBOX_PROD_PUBLIC_URL:-}"
    )
    ;;

  *)
    error \
      'R2_SANDBOX_SCOPE must be devel, staging, nonprod, or production'
    exit 1
    ;;
esac

if {
  [ "$R2_SANDBOX_SCOPE" = devel ] ||
  [ "$R2_SANDBOX_SCOPE" = staging ]
} && {
  [ "$R2_SANDBOX_MODE" = bootstrap ] ||
  [ "$R2_SANDBOX_MODE" = promote ] ||
  [ "$R2_SANDBOX_MODE" = rollback ]
}; then

  error \
    "$R2_SANDBOX_SCOPE supports only dry-run, canary, or verify-live. Use nonprod for a shared-pair change."

  exit 1
fi

R2_ENDPOINT="https://${CF_SANDBOX_R2_ACCOUNT_ID}.r2.cloudflarestorage.com"

if [ "$R2_SANDBOX_MODE" = rollback ]; then
  for name in \
    GH_TOKEN \
    GITHUB_REPOSITORY \
    CURRENT_R2_KEY_ID \
    CURRENT_R2_ACCESS_KEY \
    R2_PREVIOUS_CREDENTIALS
  do
    require_env "$name"
  done

  mask "$CURRENT_R2_KEY_ID"
  mask "$CURRENT_R2_ACCESS_KEY"
  mask "$R2_PREVIOUS_CREDENTIALS"

  previous_key_id=$(
    jq -er \
      '.key_id | strings | select(length > 0)' \
      <<<"$R2_PREVIOUS_CREDENTIALS"
  )

  previous_access_key=$(
    jq -er \
      '.access_key | strings | select(length > 0)' \
      <<<"$R2_PREVIOUS_CREDENTIALS"
  )

  mask "$previous_key_id"
  mask "$previous_access_key"

  install_cleanup_traps

  verify_targets \
    "$previous_key_id" \
    "$previous_access_key"

  write_live_pair \
    "$previous_key_id" \
    "$previous_access_key"

  save_current_pair_for_rollback

  notice \
    "Rollback completed for $R2_SANDBOX_SCOPE. Run verify-live before any later promotion."

  exit 0
fi

if [ "$R2_SANDBOX_MODE" = verify-live ]; then
  for name in \
    CURRENT_R2_KEY_ID \
    CURRENT_R2_ACCESS_KEY
  do
    require_env "$name"
  done

  mask "$CURRENT_R2_KEY_ID"
  mask "$CURRENT_R2_ACCESS_KEY"

  install_cleanup_traps

  verify_targets \
    "$CURRENT_R2_KEY_ID" \
    "$CURRENT_R2_ACCESS_KEY"

  notice \
    "Current GitHub-injected $R2_SANDBOX_SCOPE credential passed verification."

  exit 0
fi

require_env CF_SANDBOX_R2_TOKEN_MINTER

if [ "$R2_SANDBOX_MODE" = dry-run ]; then
  permission_group_id \
    'Workers R2 Storage Bucket Item Read' \
    >/dev/null

  permission_group_id \
    'Workers R2 Storage Bucket Item Write' \
    >/dev/null

  notice \
    "Read-only Cloudflare configuration check passed for $R2_SANDBOX_SCOPE."

  exit 0
fi

if [ "$R2_SANDBOX_MODE" = bootstrap ] ||
   [ "$R2_SANDBOX_MODE" = promote ]; then

  require_env GH_TOKEN
  require_env GITHUB_REPOSITORY
fi

if [ "$R2_SANDBOX_MODE" = promote ]; then
  require_env CURRENT_R2_KEY_ID
  require_env CURRENT_R2_ACCESS_KEY

  mask "$CURRENT_R2_KEY_ID"
  mask "$CURRENT_R2_ACCESS_KEY"
fi

if [ "$R2_SANDBOX_MODE" = bootstrap ]; then
  assert_secret_names_absent \
    "$R2_LIVE_KEY_ID_SECRET" \
    "$R2_LIVE_ACCESS_KEY_SECRET" \
    "$R2_PREVIOUS_CREDENTIALS_SECRET"
fi

mint_rotation_pair

install_cleanup_traps

verify_targets \
  "$rotation_token_id" \
  "$TEST_SECRET_ACCESS_KEY"

if [ "$R2_SANDBOX_MODE" = canary ]; then
  notice \
    "Canary passed for $R2_SANDBOX_SCOPE. The temporary token and exact test objects will be removed."

  exit 0
fi

if [ "$R2_SANDBOX_MODE" = bootstrap ]; then
  # Preserve the pair once a secret write could have succeeded. It expires
  # automatically after the short sandbox TTL.
  retain_rotation_token=true

  write_bootstrap_pair \
    "$rotation_token_id" \
    "$TEST_SECRET_ACCESS_KEY"

  notice \
    "Bootstrap completed for $R2_SANDBOX_SCOPE. Run verify-live next."

  exit 0
fi

save_current_pair_for_rollback

retain_rotation_token=true

write_live_pair \
  "$rotation_token_id" \
  "$TEST_SECRET_ACCESS_KEY"

notice \
  "Promotion completed for $R2_SANDBOX_SCOPE. Run verify-live next."
