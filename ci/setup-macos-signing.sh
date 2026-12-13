#!/usr/bin/env bash
set -euo pipefail

repo=portchime/portchime
environment=macos-signing
endpoint="repos/$repo/environments/$environment"
export GH_HOST=github.com
if [[ $(gh api "$endpoint" --jq '.deployment_branch_policy.custom_branch_policies') != true ||
      $(gh api "$endpoint/deployment-branch-policies" --jq '
        .total_count == 1 and .branch_policies[0].type == "branch" and .branch_policies[0].name == "main"
      ') != true ]]; then
    echo "Restrict $repo's $environment environment to the main branch before adding secrets." >&2
    exit 1
fi

p12=$(osascript -e 'POSIX path of (choose file with prompt "Select the Developer ID Application backup (.p12)")')
key=$(osascript -e 'POSIX path of (choose file with prompt "Select the App Store Connect team key (.p8)")')
IFS= read -r -s -p "Password for the .p12 backup: " password
printf '\n'
: "${password:?An export password is required.}"
# Check for both halves of the identity without printing or extracting the private key.
info=$(printf '%s\n' "$password" | /usr/bin/openssl pkcs12 -in "$p12" -passin stdin -info -noout 2>&1) || {
    echo "Cannot open the .p12 file. Check the password and backup." >&2
    exit 1
}
if [[ $info != *"Certificate bag"* || $info != *"Shrouded Keybag"* ]]; then
    echo "Export the certificate and private key together from My Certificates." >&2
    exit 1
fi
subject=$(printf '%s\n' "$password" |
    /usr/bin/openssl pkcs12 -in "$p12" -passin stdin -clcerts -nokeys |
    /usr/bin/openssl x509 -noout -subject -nameopt RFC2253)
if [[ $subject != *"CN=Developer ID Application: Seeded Solutions LLC ("* ]]; then
    echo "Expected the Seeded Solutions LLC Developer ID Application certificate." >&2
    exit 1
fi

if [[ ${key##*/} =~ ^AuthKey_([[:alnum:]]+)\.p8$ ]]; then
    key_id=${BASH_REMATCH[1]}
else
    IFS= read -r -p "App Store Connect Key ID: " key_id
fi
IFS= read -r -p "App Store Connect Issuer ID (UUID): " issuer
xcrun notarytool history --key "$key" --key-id "$key_id" --issuer "$issuer" >/dev/null
IFS= read -r -p "Set or replace all five Apple secrets in $repo / $environment? [y/N] " confirm
[[ $confirm == y || $confirm == Y ]] || exit 1

# Standard input keeps the password and private keys out of command arguments and shell history.
upload=(gh secret set --repo "$repo" --env "$environment")
base64 -i "$p12" | "${upload[@]}" MACOS_P12_BASE64
printf '%s' "$password" | "${upload[@]}" MACOS_P12_PASSWORD
unset password
base64 -i "$key" | "${upload[@]}" NOTARY_KEY_BASE64
printf '%s' "$key_id" | "${upload[@]}" NOTARY_KEY_ID
printf '%s' "$issuer" | "${upload[@]}" NOTARY_ISSUER_ID
gh secret list --repo "$repo" --env "$environment" --json name --jq '.[].name'
