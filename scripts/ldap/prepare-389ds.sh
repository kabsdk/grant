#!/usr/bin/env bash
# One-file preparation for an existing 389 DS suffix. All LDIF is embedded.
set +x
set -euo pipefail
export LC_ALL=C LDAPNOINIT=1

usage() {
  cat <<'HELP'
Usage: prepare-389ds.sh --dry-run | --apply

Set ALL of these environment variables; none has a default:
  LDAP_SOCKET                    Absolute path to the instance's LDAPI socket
  LDAP_ADMIN_DN                  Administrator bind DN
  LDAP_ADMIN_PASSWORD            Administrator password
  LDAP_SUFFIX                    Existing suffix DN
  LDAP_BIND_DN                   Grant's ordinary account (uid= or cn= in its own OU)
  GRANT_LDAP_PASSWORD            Grant's ordinary account password
  LDAP_USERS_BASE_DN             People OU directly below the suffix
  LDAP_SERVICE_ACCOUNTS_BASE_DN  Service accounts OU directly below the suffix
  LDAP_GROUPS_BASE_DN            Groups OU directly below the suffix

Requires Bash 4+, OpenLDAP clients (ldapsearch, ldapcompare, ldapadd,
ldapmodify, ldapwhoami), base64, mktemp, tr, cat and rm.
Authenticates with the supplied administrator password over LDAPI only.
Uses four separate OUs directly below the suffix. Use simple, unescaped ASCII DNs.
Existing credentials and runtime password rules are preserved on reruns.
HELP
}
fail() { printf 'Preparation failed: %s\n' "$*" >&2; exit 1; }
if [[ $# == 1 && ( $1 == --help || $1 == -h ) ]]; then usage; exit 0; fi
[[ $# == 1 && ( $1 == --dry-run || $1 == --apply ) ]] || { usage >&2; exit 1; }
mode=$1
(( BASH_VERSINFO[0] >= 4 )) || fail 'Bash 4 or later is required.'
for name in LDAP_SOCKET LDAP_ADMIN_DN LDAP_ADMIN_PASSWORD LDAP_SUFFIX LDAP_BIND_DN \
  GRANT_LDAP_PASSWORD LDAP_USERS_BASE_DN LDAP_SERVICE_ACCOUNTS_BASE_DN LDAP_GROUPS_BASE_DN; do
  [[ -n ${!name:-} ]] || fail "Set $name explicitly."
done
for program in ldapsearch ldapcompare ldapadd ldapmodify ldapwhoami base64 mktemp tr cat rm; do
  command -v "$program" >/dev/null || fail "Install the required command: $program."
done
[[ $LDAP_SOCKET == /* && -S $LDAP_SOCKET ]] || fail 'LDAP_SOCKET must name an accessible local Unix socket; enable LDAPI on the existing instance.'
for name in LDAP_ADMIN_PASSWORD GRANT_LDAP_PASSWORD; do
  secret=${!name}
  (( ${#secret} <= 4096 )) || fail "$name must contain 1–4096 bytes."
done
unset secret

# Deliberately support the straightforward Grant layout, rather than parse
# arbitrary escaped or multivalued LDAP RDNs in a shell script.
rdn='[[:alpha:]][[:alnum:]-]*=[[:alnum:]_][[:alnum:]_. @-]*'
for name in LDAP_ADMIN_DN LDAP_SUFFIX LDAP_BIND_DN LDAP_USERS_BASE_DN \
  LDAP_SERVICE_ACCOUNTS_BASE_DN LDAP_GROUPS_BASE_DN; do
  value=${!name}
  [[ $value =~ ^$rdn(,$rdn)*$ && $value != *' ,'* && $value != *' ' ]] ||
    fail "$name must be a simple ASCII DN without escaped or multivalued RDNs."
done
[[ ${LDAP_BIND_DN%%=*} =~ ^([uU][iI][dD]|[cC][nN])$ && $LDAP_BIND_DN == *,* ]] ||
  fail 'LDAP_BIND_DN must start with uid= or cn= below its own organizational unit.'
system_dn=${LDAP_BIND_DN#*,}
declare -A units=()
for dn in "$LDAP_USERS_BASE_DN" "$LDAP_SERVICE_ACCOUNTS_BASE_DN" "$LDAP_GROUPS_BASE_DN" "$system_dn"; do
  [[ ${dn%%=*} == [oO][uU] && ${dn#*,} != "$dn" && ${dn#*,} == "$LDAP_SUFFIX" ]] ||
    fail 'Use separate people, services, groups and system OUs directly below LDAP_SUFFIX, spelled consistently.'
  [[ -z ${units[${dn,,}]+present} ]] || fail 'Use four separate people, services, groups and system OUs.'
  units[${dn,,}]=1
done
[[ ${LDAP_BIND_DN,,} != "${LDAP_ADMIN_DN,,}" ]] || fail "Grant's ordinary account must differ from the administrator."

# Protect credentials and the generated LDIF; never place passwords in argv.
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
printf '%s' "$LDAP_ADMIN_PASSWORD" > "$work/admin-password"
printf '%s' "$GRANT_LDAP_PASSWORD" > "$work/grant-password"
# Encode every path byte so spaces and reserved URI characters stay local.
uri=ldapi://
for ((i=0; i<${#LDAP_SOCKET}; i++)); do
  printf -v encoded '%%%02X' "'${LDAP_SOCKET:i:1}"
  uri+=$encoded
done
admin=(-x -H "$uri" -D "$LDAP_ADMIN_DN" -y "$work/admin-password" -o nettimeout=5)
grant=(-x -H "$uri" -D "$LDAP_BIND_DN" -y "$work/grant-password" -o nettimeout=5)
b64() { printf '%s' "$1" | base64 | tr -d '\n'; }

# Grant reads every person and group in one paged search per base, more than
# 389 DS's default 2000 entries; its own account has no search limits.
limits=(nsSizeLimit nsLookThroughLimit nsPagedSizeLimit nsPagedLookThroughLimit)
# Read one entry. Missing entries are valid during planning; other failures
# stop before writes. Suppress raw diagnostics, which may include supplied data.
read_entry() {
  current_dn=$1
  if current=$(ldapsearch "${admin[@]}" -LLL -o ldif-wrap=no -l 30 \
    -b "$current_dn" -s base '(objectClass=*)' '*' passwordAdminDN pwdPolicySubentry "${limits[@]}" 2>"$work/error"); then
    [[ -n $current ]] || fail 'The administrator could not read an expected directory entry.'
    exists=true
  else
    status=$?
    [[ $status == 32 ]] || fail 'Cannot inspect the directory; check administrator credentials, socket access and permissions.'
    current=''
    exists=false
  fi
}
# ldapsearch does not wrap lines; decode base64 values when needed.
values() {
  local line attribute value
  while IFS= read -r line; do
    [[ $line == *:* && $line != \#* ]] || continue
    attribute=${line%%:*}
    [[ ${attribute,,} == "${1,,}" ]] || continue
    value=${line#*:}
    if [[ $value == :* ]]; then
      printf '%s' "${value#: }" | base64 -d
      printf '\n'
    else
      printf '%s\n' "${value# }"
    fi
  done <<< "$current"
}
has_value() {
  local value status
  while IFS= read -r value; do
    [[ ${value,,} != "${2,,}" ]] || return 0
  done < <(values "$1")
  # Delegate DN normalization to LDAP for the policy association attributes.
  case ${1,,} in
    costemplatedn|pwdpolicysubentry|nsslapd-rootdn)
      if ldapcompare "${admin[@]}" "$current_dn" "$1:$2" >"$work/compare" 2>"$work/error"; then
        status=0
      else status=$?; fi
      case $status in
        6) return 0 ;;
        5|16) return 1 ;;
        *) fail 'Cannot compare an existing directory attribute.' ;;
      esac ;;
  esac
  return 1
}
count_values() {
  local value
  count=0
  while IFS= read -r value; do ((count+=1)); done < <(values "$1")
}

ldapwhoami "${admin[@]}" >"$work/identity" 2>"$work/error" ||
  fail 'Administrator bind failed; check LDAP_ADMIN_DN and LDAP_ADMIN_PASSWORD.'
read_entry cn=config
[[ $exists == true ]] || fail 'The administrator must be able to read 389 DS configuration.'
count_values nsslapd-rootdn
[[ $count == 1 ]] || fail 'Cannot inspect the 389 DS administrator DN.'
if has_value nsslapd-rootdn "$LDAP_BIND_DN"; then fail "Grant's ordinary account must differ from the directory administrator."; fi
read_entry "$LDAP_SUFFIX"
[[ $exists == true ]] || fail 'Create the suffix with your directory administration tools before preparation.'
plugin_dn='cn=MemberOf Plugin,cn=plugins,cn=config'
read_entry "$plugin_dn"
[[ $exists == true ]] || fail 'Preparation requires 389 DS with its MemberOf plugin.'
for attribute in memberOfGroupAttr memberOfAttr; do
  count_values "$attribute"
  [[ $attribute != memberOfGroupAttr ]] || wanted=member
  [[ $attribute != memberOfAttr ]] || wanted=memberOf
  if (( count > 0 )); then
    if [[ $count != 1 ]] || ! has_value "$attribute" "$wanted"; then
      fail "MemberOf has a custom $attribute; inspect it before preparation."
    fi
  fi
done

: > "$work/add.ldif"
: > "$work/modify.ldif"
changed=no
declare -A missing=()
# Every supplied entry is checked before any LDIF is applied. Password rules
# belong to Grant after creation; reruns check their structure and keep values.
entry() {
  local dn=$1 record line attribute value
  record=$(cat)
  read_entry "$dn"
  if [[ $exists == false ]]; then
    printf 'dn: %s\n%s\n\n' "$dn" "$record" >> "$work/add.ldif"
    missing[${dn,,}]=1
    printf 'Create %s\n' "$dn"
    changed=yes
    return
  fi
  while IFS= read -r line; do
    attribute=${line%%:*}
    [[ ${attribute,,} != userpassword ]] || continue
    if [[ $dn == "$policy_dn" && ${attribute,,} != objectclass && ${attribute,,} != cn ]]; then continue; fi
    value=${line#*:}
    if [[ $value == :* ]]; then value=$(printf '%s' "${value#: }" | base64 -d); else value=${value# }; fi
    has_value "$attribute" "$value" || fail "Existing entry $dn has incompatible $attribute; inspect it before preparation."
  done <<< "$record"
  count_values passwordAdminDN
  (( count == 0 )) || fail "Existing entry $dn has passwordAdminDN; remove that password-policy bypass before preparation."
  if [[ $dn == "$LDAP_BIND_DN" ]]; then
    ldapwhoami "${grant[@]}" >"$work/identity" 2>"$work/error" ||
      fail "Grant's existing account does not accept the supplied password; preparation will not reset it."
  fi
}
# One idempotent attribute modification per record keeps the LDIF explicit.
# delete removes one earlier value and keeps the attribute's other values.
modify() {
  local dn=$1 operation=$2 attribute=$3 wanted=$4 note=''
  if [[ -n ${missing[${dn,,}]+present} ]]; then current=''; exists=false; else read_entry "$dn"; fi
  if [[ $operation == delete ]]; then
    if [[ $exists == false ]] || ! has_value "$attribute" "$wanted"; then return 0; fi
    note=' (remove an earlier value)'
  elif [[ $exists == true ]]; then
    if has_value "$attribute" "$wanted"; then
      if [[ $operation == add ]]; then return; fi
      count_values "$attribute"
      if (( count == 1 )); then return; fi
    fi
  fi
  printf 'dn: %s\nchangetype: modify\n%s: %s\n%s:: %s\n\n' \
    "$dn" "$operation" "$attribute" "$attribute" "$(b64 "$wanted")" >> "$work/modify.ldif"
  printf 'Modify %s: %s%s\n' "$dn" "$attribute" "$note"
  changed=yes
}
# 389 DS's standard local-policy naming embeds the people's DN in an RDN.
policy_container="cn=nsPwPolicyContainer,$LDAP_USERS_BASE_DN"
escape_rdn() { local value=$1; value=${value//=/\\3D}; printf '%s' "${value//,/\\2C}"; }
policy_cn="cn=nsPwPolicyEntry_subtree,$LDAP_USERS_BASE_DN"
template_cn="cn=nsPwTemplateEntry,$LDAP_USERS_BASE_DN"
policy_dn="cn=$(escape_rdn "$policy_cn"),$policy_container"
template_dn="cn=$(escape_rdn "$template_cn"),$policy_container"
for dn in "$LDAP_USERS_BASE_DN" "$LDAP_SERVICE_ACCOUNTS_BASE_DN" "$LDAP_GROUPS_BASE_DN" "$system_dn"; do
  ou=${dn%%,*}; ou=${ou#*=}
  entry "$dn" <<LDIF
objectClass: top
objectClass: organizationalUnit
ou: $ou
LDIF
done
account=${LDAP_BIND_DN%%,*}; account=${account#*=}
if [[ ${LDAP_BIND_DN%%=*} == [cC][nN] ]]; then account_cn=$account; else account_cn=Grant; fi
entry "$LDAP_BIND_DN" <<LDIF
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: inetOrgPerson
uid: $account
cn: $account_cn
sn: Grant
userPassword:: $(b64 "$GRANT_LDAP_PASSWORD")
LDIF
entry "$policy_container" <<'LDIF'
objectClass: top
objectClass: nsContainer
cn: nsPwPolicyContainer
LDIF
entry "$policy_dn" <<LDIF
objectClass: top
objectClass: ldapsubentry
objectClass: passwordpolicy
cn: $policy_cn
passwordLockout: off
passwordMinLength: 8
passwordCheckSyntax: off
passwordExp: off
passwordMaxAge: 0
passwordHistory: off
passwordInHistory: 0
passwordMustChange: off
passwordMinAge: 0
passwordMinCategories: 0
passwordMinDigits: 1
passwordMinUppers: 1
passwordMinLowers: 1
passwordMinSpecials: 1
passwordMinAlphas: 0
passwordMaxRepeats: 0
passwordMin8bit: 0
passwordPalindrome: off
passwordDictCheck: off
LDIF
entry "$template_dn" <<LDIF
objectClass: top
objectClass: cosTemplate
objectClass: extensibleObject
cn: $template_cn
cosPriority: 1
pwdPolicySubentry: $policy_dn
LDIF
entry "cn=nsPwPolicy_CoS,$LDAP_USERS_BASE_DN" <<LDIF
objectClass: top
objectClass: ldapsubentry
objectClass: cosSuperDefinition
objectClass: cosPointerDefinition
cn: nsPwPolicy_CoS
cosAttribute: pwdpolicysubentry default operational
cosTemplateDn: $template_dn
LDIF

for limit in "${limits[@]}"; do modify "$LDAP_BIND_DN" replace "$limit" -1; done
modify cn=config replace nsslapd-pwpolicy-local on
modify cn=config replace nsslapd-pwpolicy-inherit-global off
modify cn=config replace nsslapd-dynamic-plugins on
modify "$plugin_dn" replace nsslapd-pluginEnabled on
modify "$plugin_dn" replace memberOfGroupAttr member
modify "$plugin_dn" replace memberOfAttr memberOf
for dn in "$LDAP_USERS_BASE_DN" "$LDAP_SERVICE_ACCOUNTS_BASE_DN" "$LDAP_GROUPS_BASE_DN"; do
  modify "$dn" add aci "(targetattr=\"*\")(version 3.0; acl \"Grant manages this subtree\"; allow (all) userdn=\"ldap:///$LDAP_BIND_DN\";)"
done
modify "$LDAP_USERS_BASE_DN" add aci '(targetattr="userPassword")(version 3.0; acl "Grant prevents direct self password writes"; deny (write) userdn="ldap:///self";)'
# Readers get the named attributes only. An earlier rule allowed everything
# except userPassword, which in 389 DS includes operational attributes such as
# passwordHistory. A rerun removes exactly that value, in the form this script
# installed and the form the v0.1.3 and v0.1.4 guides had operators add by
# hand, and no other access rule.
readable='objectClass || cn || sn || givenName || displayName || uid || mail || description'
readable+=' || uidNumber || gidNumber || homeDirectory || loginShell || gecos || member || memberOf'
readable+=' || ou || dc || o || nsAccountLock || entryUUID || nsUniqueId || entryDN'
readable+=' || createTimestamp || modifyTimestamp'
readers="(version 3.0; acl \"Grant LDAP readers\"; allow (read, search, compare) groupdn=\"ldap:///cn=g_ldap_reader,$LDAP_GROUPS_BASE_DN\";)"
modify "$LDAP_SUFFIX" add aci "(targetattr=\"$readable\")$readers"
modify "$LDAP_SUFFIX" delete aci "(targetattr!=\"userPassword\")$readers"
modify "$LDAP_SUFFIX" delete aci "(targetattr!=\"userPassword\")${readers/Grant LDAP readers/LDAP readers read the directory}"

# Report, and leave, rules that let every client, or every account, read below
# the suffix: through them more than g_ldap_reader read people's details.
ldapsearch "${admin[@]}" -LLL -o ldif-wrap=no -l 30 -b "$LDAP_SUFFIX" '(aci=*)' aci >"$work/rules" 2>"$work/error" ||
  fail 'Cannot read the access rules below the suffix.'
rule_dn=''
while IFS= read -r line; do
  case $line in
    dn::*) rule_dn=$(printf '%s' "${line#dn:: }" | base64 -d); continue ;;
    dn:*) rule_dn=${line#dn: }; continue ;;
    [aA][cC][iI]::*) rule=$(printf '%s' "${line#*:: }" | base64 -d) ;;
    [aA][cC][iI]:*) rule=${line#*: } ;;
    *) continue ;;
  esac
  lower=${rule,,}; lower=${lower// /}
  [[ $lower == *'allow('* ]] || continue
  rights=${lower#*allow(}; rights=${rights%%)*}
  [[ ,$rights, == *,read,* || ,$rights, == *,search,* || ,$rights, == *,all,* ]] || continue
  case $lower in
    *'userdn="ldap:///anyone"'*) who='Any client, signed in or not,' ;;
    *'userdn="ldap:///all"'*) who='Every account' ;;
    *) continue ;;
  esac
  name=${rule#*acl \"}; name=${name%%\"*}
  printf 'Note: %s can read below %s through the rule "%s". Preparation leaves it; remove it if only g_ldap_reader should read.\n' "$who" "$rule_dn" "$name"
done < "$work/rules"

if [[ $mode == --dry-run ]]; then printf 'Preview only; nothing changed.\n'; exit 0; fi
if [[ -s $work/add.ldif ]]; then
  ldapadd "${admin[@]}" -f "$work/add.ldif" >"$work/result" 2>"$work/error" ||
    fail 'Could not create the planned entries. Inspect the directory permissions and layout, then rerun.'
fi
if [[ -s $work/modify.ldif ]]; then
  ldapmodify "${admin[@]}" -f "$work/modify.ldif" >"$work/result" 2>"$work/error" ||
    fail 'Could not apply the planned settings. Inspect the directory permissions and configuration, then rerun.'
fi
ldapwhoami "${grant[@]}" >"$work/identity" 2>"$work/error" || fail "Preparation finished but Grant's ordinary account could not bind."
printf 'Preparation complete; the ordinary Grant account can bind.\nChanged: %s\n' "$changed"
printf 'ldap.bind_dn: %s\nldap.users_base_dn: %s\nldap.service_accounts_base_dn: %s\nldap.groups_base_dn: %s\n' \
  "$LDAP_BIND_DN" "$LDAP_USERS_BASE_DN" "$LDAP_SERVICE_ACCOUNTS_BASE_DN" "$LDAP_GROUPS_BASE_DN"
