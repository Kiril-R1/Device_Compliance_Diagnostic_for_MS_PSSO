#!/bin/zsh

# Device Compliance diagnostic for Microsoft Platform SSO registered Macs
#
# Created by Kiril Rakov
#
# Checks a Mac against the Jamf Pro smart group that defines device compliance
# (the "Compliance Group" used by the Jamf <-> Microsoft Entra ID integration) and shows
# the user exactly what is (not) compliant with swiftDialog.
#
# How it works:
#   1. Reads the criteria of the compliance smart group from the Jamf Pro API.
#   2. Evaluates every supported criterion locally on the Mac (apps, configuration
#      profiles, FileVault, macOS version).
#   3. Installs missing apps using Jamf custom triggers you map in section 1.
#   4. Also checks swiftDialog, Company Portal, Entra ID registration and Platform SSO.
#
# QUICK START
#   1. Fill in section 1 (REQUIRED SETUP) below.
#   2. Optionally adjust section 2 (branding, texts, optional checks).
#   3. Try it with DRY_RUN or SIMULATION in section 3, then set both back to "false".
#   4. Upload the script to Jamf Pro and run it from a policy (for example in Self Service).

# ============================================================================
# 1. REQUIRED SETUP  -  fill in everything in this section
# ============================================================================

# --- 1a. Jamf Pro API client (read-only) ---
# Create an API role with only the privilege "Read Smart Computer Groups", then an API
# client with that role. The Jamf Pro URL is read from the Mac's own Jamf enrollment.
# Instead of editing these three values you can pass them as Jamf script parameters
# (parameters override the values below):
#   $4 = API client ID    $5 = API client secret    $6 = compliance smart group name
API_CLIENT_ID=""
API_CLIENT_SECRET=""
COMPLIANCE_GROUP_NAME=""      # exact name of the smart group that defines compliance

# --- 1b. Jamf policy triggers (custom triggers of your install policies) ---
SWIFTDIALOG_INSTALL_TRIGGER=""       # policy that installs swiftDialog
COMPANY_PORTAL_INSTALL_TRIGGER=""    # policy that installs Company Portal

# --- 1c. Apps the script may install automatically ---
# Add one line per app:  addRemediation "<app name>" "<jamf trigger>"
# - "<app name>" must match the value of the "Application Title" criterion in your
#   smart group exactly, for example:  Microsoft Defender.app
# - If that app is missing, the script runs:  jamf policy -event <jamf trigger>
#   and waits for the app to appear. Apps without a line here are checked but never
#   installed. Add as many lines as you need.
typeset -A REMEDIATION_TRIGGERS
addRemediation() {
    REMEDIATION_TRIGGERS[$1]="$2"
}

# Example - Microsoft Defender (remove the leading # to use it):
# addRemediation "Microsoft Defender.app" "defenderinstall"

# ============================================================================
# 2. OPTIONAL SETTINGS  -  the defaults work, change only what you need
# ============================================================================

# --- Branding ---
# COMPANY_LOGO can be a URL or a local path; empty shows no icon. Use a square PNG of
# 256x256 px or larger (swiftDialog scales it to fit the icon area).
# Example (CC0 shield icon, 500x500 px):
#   COMPANY_LOGO="https://upload.wikimedia.org/wikipedia/commons/thumb/1/14/Paomedia_small-n-flat_shield-ok.svg/500px-Paomedia_small-n-flat_shield-ok.svg.png"
COMPANY_LOGO="https://upload.wikimedia.org/wikipedia/commons/thumb/1/14/Paomedia_small-n-flat_shield-ok.svg/500px-Paomedia_small-n-flat_shield-ok.svg.png"
# Icons of the result window (built-in macOS SF Symbols rendered by swiftDialog)
SUCCESS_ICON="SF=checkmark.circle.fill,colour=green"
FAILURE_ICON="SF=xmark.octagon.fill,colour=red"

# --- Texts shown to the user (markdown; \n is a line break) ---
SUPPORT_MESSAGE="Please contact IT support if you need assistance."
COMPLIANT_MESSAGE="Please **reboot** your Mac and attempt to access Microsoft resources again in **5 minutes**.\n\nIf the Mac remains non-compliant, please contact IT support."
PROFILE_HINT="Please contact IT for support."     # shown when a configuration profile is missing

# --- Optional checks ---
# CHECK_SIP="true" also requires System Integrity Protection (SIP) to be fully enabled
# (csrutil status). A Mac with SIP disabled or only partly enabled is reported as
# non-compliant. SIP cannot be changed from here, so the user is told to contact IT.
CHECK_SIP="false"
SIP_MESSAGE="**System Integrity Protection (SIP)** is turned off."

# --- Timing: how long to wait for an app to appear after running its trigger ---
APP_WAIT_ATTEMPTS=12
APP_WAIT_INTERVAL=10   # seconds

# --- Paths (change only if yours differ) ---
DIALOG_BIN="/usr/local/bin/dialog"
JAMF_BIN="/usr/local/bin/jamf"
COMPANY_PORTAL_PATH="/Applications/Company Portal.app"

# ============================================================================
# 3. TEST MODES  -  both off by default, set back to "false" before deploying
# ============================================================================
# DRY_RUN="true": real checks against the real Mac and the real smart group (the Jamf
# Pro API is still read), but nothing is changed:
#   - no Jamf policy/trigger is run and no inventory (recon) is submitted
#   - swcd / swcutil are not reset and gatherAADInfo is not triggered
#   - missing apps are NOT installed, so they are reported as missing
DRY_RUN="false"

# SIMULATION="true": fake results to preview the dialogs. Nothing is checked, no Jamf
# Pro API access or Jamf configuration is needed, and nothing is changed. The fake
# results are defined below. If both modes are on, SIMULATION wins.
SIMULATION="false"

# Fake result of each fixed check:
#   SIM_ENTRA / SIM_PSSO:   pass | fail
#   SIM_SIP:                pass | fail (only used when CHECK_SIP="true")
#   SIM_COMPANY_PORTAL:     pass | fail | fixed (was missing, installed) | installfail
SIM_ENTRA="pass"
SIM_COMPANY_PORTAL="fixed"
SIM_PSSO="pass"
SIM_SIP="fail"

# Fake smart group criteria:  addSimCriterion "<name>" "<search type>" "<value>" "<outcome>"
#   outcome: pass | fail | fixed (was missing, installed) | installfail (install failed)
SIM_CRIT_NAME=(); SIM_CRIT_TYPE=(); SIM_CRIT_VALUE=(); SIM_CRIT_OUTCOME=()
addSimCriterion() {
    SIM_CRIT_NAME+=("$1"); SIM_CRIT_TYPE+=("$2"); SIM_CRIT_VALUE+=("$3"); SIM_CRIT_OUTCOME+=("$4")
}
addSimCriterion "Application Title"        "is"                    "Microsoft Defender.app" "fixed"
addSimCriterion "Application Title"        "is"                    "DLP Agent.app"          "installfail"
addSimCriterion "Configuration Profile"    "is"                    "Wi-Fi Settings"         "fail"
addSimCriterion "FileVault 2 Status"       "is"                    "Encrypted"              "fail"
addSimCriterion "Operating System Version" "greater than or equal" "14.0"                   "pass"

# ============================================================================
# END OF SETTINGS  -  nothing below needs to be edited
# ============================================================================

# Jamf script parameters override the values from section 1a
[[ -n "${4:-}" ]] && API_CLIENT_ID="$4"
[[ -n "${5:-}" ]] && API_CLIENT_SECRET="$5"
[[ -n "${6:-}" ]] && COMPLIANCE_GROUP_NAME="$6"

# Jamf Pro URL: the server this Mac is enrolled in
JAMF_URL=$(defaults read /Library/Preferences/com.jamfsoftware.jamf.plist jss_url 2>/dev/null)
JAMF_URL="${JAMF_URL%/}"

ICON="${COMPANY_LOGO:-none}"   # swiftDialog hides the icon when set to "none"

TITLE_ARGS=()
if [[ "$DRY_RUN" == "true" && "$SIMULATION" != "true" ]]; then
    TITLE_ARGS=(--title "DRY RUN - no changes are made")
fi

# ============================================================================
# STATE
# ============================================================================

API_TOKEN=""
NEED_RECON="false"
FIXED_ITEMS=()    # things that were missing and were installed during this run
cpNote=""
entraStatus="bad"
cpStatus="bad"
pssoStatus="bad"
sipStatus="good"

# Compliance group criteria (parallel arrays, 1-based)
CRIT_NAME=()
CRIT_TYPE=()
CRIT_VALUE=()
CRIT_ANDOR=()
CRIT_OPEN=()
CRIT_CLOSE=()
CRIT_PASS=()      # 1 = met (or not evaluable locally), 0 = not met
CRIT_SKIPPED=()   # "true" when the criterion cannot be evaluated locally
CRIT_NOTE=()      # extra context for the user, e.g. "install failed"

PROGRESS_STEP=0
PROGRESS_TOTAL=5  # inventory, group lookup, Entra, Company Portal, Platform SSO (+ criteria)
DIALOG_PID=""
DIALOG_CMD_FILE=""

# ============================================================================
# FUNCTIONS
# ============================================================================

dialog_cmd() {
    [[ -n "$DIALOG_PID" ]] && echo "$1" >> "$DIALOG_CMD_FILE"
}

# True when nothing on the Mac may be changed (dry run or simulation)
isDryRun() {
    [[ "$DRY_RUN" == "true" || "$SIMULATION" == "true" ]]
}

# Runs the jamf binary, or only logs the command in dry run / simulation
runJamf() {
    if isDryRun; then
        echo "[DRY RUN] Would run: jamf $*"
        return 0
    fi
    "$JAMF_BIN" "$@"
}

advanceProgress() {
    PROGRESS_STEP=$(( PROGRESS_STEP + 1 ))
    local percent=$(( PROGRESS_STEP * 100 / PROGRESS_TOTAL ))
    (( percent > 100 )) && percent=100
    dialog_cmd "progress: $percent"
}

showDialog() {
    # $1 = markdown message, $2 = window height, $3 = icon (defaults to the failure icon)
    /bin/launchctl asuser "$loggedInUID" "$DIALOG_BIN" \
        --icon "${3:-$FAILURE_ICON}" \
        "${TITLE_ARGS[@]}" \
        --message "$1" \
        --messagefont "size=14" \
        --appearance "light" \
        --button1text "Done" \
        --width 600 \
        --height "${2:-360}"
}

# --- Jamf Pro API ------------------------------------------------------------

# Escapes a value for use inside a double-quoted curl config string
curlEscape() {
    local v="${1//\\/\\\\}"
    print -r -- "${v//\"/\\\"}"
}

# Credentials are passed to curl through stdin so they never show up in the process list
getApiToken() {
    local response
    response=$(/usr/bin/curl -sS --fail --max-time 30 -X POST -K - "${JAMF_URL}/api/v1/oauth/token" <<EOF
data-urlencode = "client_id=$(curlEscape "$API_CLIENT_ID")"
data-urlencode = "client_secret=$(curlEscape "$API_CLIENT_SECRET")"
data-urlencode = "grant_type=client_credentials"
EOF
    ) || return 1
    API_TOKEN=$(/usr/bin/plutil -extract access_token raw -o - - <<< "$response" 2>/dev/null)
    [[ -n "$API_TOKEN" ]]
}

apiGet() {
    # $1 = path, remaining args are passed to curl
    local path="$1"; shift
    /usr/bin/curl -sS --fail --max-time 30 -K - "$@" "${JAMF_URL}${path}" \
        <<< "header = \"Authorization: Bearer $(curlEscape "$API_TOKEN")\""
}

jsonGet() {
    # $1 = json, $2 = key path
    /usr/bin/plutil -extract "$2" raw -o - - <<< "$1" 2>/dev/null
}

# Loads the criteria of the compliance smart group into the CRIT_* arrays
loadComplianceGroup() {
    local search groupId group count i

    search=$(apiGet "/api/v3/computer-groups/smart-groups" --get \
        --data-urlencode "filter=name==\"${COMPLIANCE_GROUP_NAME}\"") || return 1
    [[ "$(jsonGet "$search" totalCount)" -ge 1 ]] 2>/dev/null || {
        echo "Error: smart group '${COMPLIANCE_GROUP_NAME}' not found"
        return 1
    }
    groupId=$(jsonGet "$search" results.0.id)
    [[ -n "$groupId" ]] || return 1

    group=$(apiGet "/api/v3/computer-groups/smart-groups/${groupId}") || return 1
    count=$(jsonGet "$group" criteria)
    [[ "$count" == <-> ]] || { echo "Error: smart group has no criteria"; return 1; }

    for ((i=0; i<count; i++)); do
        CRIT_NAME+=("$(jsonGet "$group" "criteria.$i.name")")
        CRIT_TYPE+=("$(jsonGet "$group" "criteria.$i.searchType")")
        CRIT_VALUE+=("$(jsonGet "$group" "criteria.$i.value")")
        CRIT_ANDOR+=("${(L)$(jsonGet "$group" "criteria.$i.andOr")}")
        CRIT_OPEN+=("$(jsonGet "$group" "criteria.$i.openingParen")")
        CRIT_CLOSE+=("$(jsonGet "$group" "criteria.$i.closingParen")")
    done
    echo "Loaded ${count} criteria from smart group '${COMPLIANCE_GROUP_NAME}'"
}

# Simulation: loads the fake criteria instead of reading the smart group
loadSimulatedGroup() {
    local i
    for ((i=1; i<=${#SIM_CRIT_NAME}; i++)); do
        CRIT_NAME+=("${SIM_CRIT_NAME[$i]}")
        CRIT_TYPE+=("${SIM_CRIT_TYPE[$i]}")
        CRIT_VALUE+=("${SIM_CRIT_VALUE[$i]}")
        CRIT_ANDOR+=("and")
        CRIT_OPEN+=("false")
        CRIT_CLOSE+=("false")
    done
    echo "[SIMULATION] Loaded ${#CRIT_NAME} fake criteria"
}

# --- Criterion evaluation ----------------------------------------------------

# Compares a Jamf search type against a list of candidate values (one per line).
# Returns 0 = criterion met, 1 = not met, 2 = search type not supported.
textMatches() {
    local searchType="$1" value="$2" candidates="$3" matched=1

    case "$searchType" in
        is|"is not")
            print -r -- "$candidates" | grep -Fxqi -- "$value" && matched=0 ;;
        has|"does not have"|like|"not like")
            print -r -- "$candidates" | grep -Fqi -- "$value" && matched=0 ;;
        "matches regex"|"does not match regex")
            print -r -- "$candidates" | grep -Eqi -- "$value" && matched=0 ;;
        *) return 2 ;;
    esac

    case "$searchType" in
        "is not"|"does not have"|"not like"|"does not match regex")
            matched=$(( 1 - matched )) ;;
    esac
    return $matched
}

# Prints -1, 0 or 1 when version $1 is lower than, equal to or greater than $2
versionCompare() {
    local first
    [[ "$1" == "$2" ]] && { echo 0; return; }
    first=$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)
    [[ "$first" == "$1" ]] && echo -1 || echo 1
}

osVersionMatches() {
    local searchType="$1" value="$2" current cmp
    current=$(sw_vers -productVersion)
    cmp=$(versionCompare "$current" "$value")
    case "$searchType" in
        "greater than"|"more than")       (( cmp > 0 )) ;;
        "greater than or equal")          (( cmp >= 0 )) ;;
        "less than")                      (( cmp < 0 )) ;;
        "less than or equal")             (( cmp <= 0 )) ;;
        *) textMatches "$searchType" "$value" "$current"; return $? ;;
    esac
}

# Sets CRIT_RESULT to pass, fail or skip (criterion cannot be evaluated locally)
evaluateCriterion() {
    local name="$1" searchType="$2" value="$3" candidates rc

    CRIT_RESULT="skip"
    case "$name" in
        "Application Title")
            candidates=$(/usr/bin/find /Applications /System/Applications -maxdepth 2 -name "*.app" 2>/dev/null | sed 's|.*/||')
            textMatches "$searchType" "$value" "$candidates"; rc=$? ;;
        "Configuration Profile")
            candidates=$(/usr/bin/profiles -C -v 2>/dev/null | sed -n 's/^.*attribute: name: //p')
            textMatches "$searchType" "$value" "$candidates"; rc=$? ;;
        "FileVault 2 Status"|"FileVault 2 Partition Encryption State")
            if fdesetup status 2>/dev/null | grep -q "FileVault is On"; then
                candidates="Encrypted"
            else
                candidates="Not Encrypted"
            fi
            textMatches "$searchType" "$value" "$candidates"; rc=$? ;;
        "Operating System Version")
            osVersionMatches "$searchType" "$value"; rc=$? ;;
        *)
            return 0 ;;
    esac

    case $rc in
        0) CRIT_RESULT="pass" ;;
        1) CRIT_RESULT="fail" ;;
    esac
}

# Runs the install trigger mapped to a missing app and waits for it to appear
remediateApp() {
    local idx="$1" try trigger
    trigger="${REMEDIATION_TRIGGERS[${CRIT_VALUE[$idx]}]}"

    # Returns 0 = installed, 1 = install failed, 2 = nothing to remediate
    [[ "${CRIT_NAME[$idx]}" == "Application Title" ]] || return 2
    case "${CRIT_TYPE[$idx]}" in is|has|like) ;; *) return 2 ;; esac
    [[ -n "$trigger" ]] || return 2

    if isDryRun; then
        echo "[DRY RUN] Would install ${CRIT_VALUE[$idx]} with trigger '${trigger}'"
        return 2
    fi

    echo "Attempting to install ${CRIT_VALUE[$idx]} with trigger '${trigger}'..."
    dialog_cmd "progresstext: Installing ${CRIT_VALUE[$idx]}…"
    "$JAMF_BIN" policy -event "$trigger"

    for ((try=1; try<=APP_WAIT_ATTEMPTS; try++)); do
        evaluateCriterion "${CRIT_NAME[$idx]}" "${CRIT_TYPE[$idx]}" "${CRIT_VALUE[$idx]}"
        if [[ "$CRIT_RESULT" == "pass" ]]; then
            echo "${CRIT_VALUE[$idx]} installation completed."
            NEED_RECON="true"
            FIXED_ITEMS+=("**${CRIT_VALUE[$idx]%.app}** was missing and has been installed")
            return 0
        fi
        sleep "$APP_WAIT_INTERVAL"
    done
    echo "Attempt to install ${CRIT_VALUE[$idx]} has failed"
    return 1
}

# Simulation: applies the fake outcome defined for criterion $1
simulateCriterion() {
    local idx="$1"
    sleep 1
    case "${SIM_CRIT_OUTCOME[$idx]}" in
        pass)
            echo "[SIMULATION] Met: ${CRIT_NAME[$idx]} ${CRIT_TYPE[$idx]} ${CRIT_VALUE[$idx]}"
            CRIT_PASS[$idx]=1 ;;
        fixed)
            echo "[SIMULATION] Was missing, installed: ${CRIT_NAME[$idx]} ${CRIT_TYPE[$idx]} ${CRIT_VALUE[$idx]}"
            FIXED_ITEMS+=("**${CRIT_VALUE[$idx]%.app}** was missing and has been installed")
            CRIT_PASS[$idx]=1 ;;
        installfail)
            echo "[SIMULATION] Install failed: ${CRIT_NAME[$idx]} ${CRIT_TYPE[$idx]} ${CRIT_VALUE[$idx]}"
            CRIT_PASS[$idx]=0
            CRIT_NOTE[$idx]="install failed" ;;
        *)
            echo "[SIMULATION] NOT met: ${CRIT_NAME[$idx]} ${CRIT_TYPE[$idx]} ${CRIT_VALUE[$idx]}"
            CRIT_PASS[$idx]=0 ;;
    esac
}

checkCriteria() {
    local idx rc
    for ((idx=1; idx<=${#CRIT_NAME}; idx++)); do
        dialog_cmd "progresstext: Checking ${CRIT_NAME[$idx]} ${CRIT_VALUE[$idx]}…"

        if [[ "$SIMULATION" == "true" ]]; then
            simulateCriterion "$idx"
            advanceProgress
            continue
        fi

        evaluateCriterion "${CRIT_NAME[$idx]}" "${CRIT_TYPE[$idx]}" "${CRIT_VALUE[$idx]}"

        case "$CRIT_RESULT" in
            skip)
                echo "Not evaluated locally: ${CRIT_NAME[$idx]} ${CRIT_TYPE[$idx]} ${CRIT_VALUE[$idx]}"
                CRIT_SKIPPED[$idx]="true"
                CRIT_PASS[$idx]=1 ;;
            pass)
                echo "Met: ${CRIT_NAME[$idx]} ${CRIT_TYPE[$idx]} ${CRIT_VALUE[$idx]}"
                CRIT_PASS[$idx]=1 ;;
            fail)
                echo "NOT met: ${CRIT_NAME[$idx]} ${CRIT_TYPE[$idx]} ${CRIT_VALUE[$idx]}"
                [[ "${CRIT_NAME[$idx]}" == "Configuration Profile" ]] && \
                    echo "Configuration profile requirement not met: ${CRIT_TYPE[$idx]} '${CRIT_VALUE[$idx]}' - profiles cannot be installed by this script, user is told to contact IT support"
                remediateApp "$idx"; rc=$?
                case $rc in
                    0) CRIT_PASS[$idx]=1 ;;
                    1) CRIT_PASS[$idx]=0; CRIT_NOTE[$idx]="install failed" ;;
                    *) CRIT_PASS[$idx]=0 ;;
                esac ;;
        esac
        advanceProgress
    done
}

# Evaluates the smart group logic (and/or, parentheses) using the criterion results
groupIsCompliant() {
    local expr="" idx op verdict allPass="true"

    for ((idx=1; idx<=${#CRIT_NAME}; idx++)); do
        [[ "${CRIT_PASS[$idx]}" == "1" ]] || allPass="false"
        if (( idx > 1 )); then
            [[ "${CRIT_ANDOR[$idx]}" == "or" ]] && op="||" || op="&&"
            expr+=" $op "
        fi
        [[ "${CRIT_OPEN[$idx]}" == "true" ]] && expr+="("
        expr+="${CRIT_PASS[$idx]}"
        [[ "${CRIT_CLOSE[$idx]}" == "true" ]] && expr+=")"
    done

    verdict=$(/bin/zsh -fc "print -- \$(( $expr ))" 2>/dev/null)
    case "$verdict" in
        1) return 0 ;;
        0) return 1 ;;
    esac
    # Unparsable group logic: require every criterion
    [[ "$allPass" == "true" ]]
}

# Prints a user-friendly explanation of why a criterion is not met
describeCriterion() {
    local idx="$1"
    local name="${CRIT_NAME[$idx]}" type="${CRIT_TYPE[$idx]}" value="${CRIT_VALUE[$idx]}" note="${CRIT_NOTE[$idx]}"
    local label="${value%.app}" negative="false"

    case "$type" in "is not"|"does not have"|"not like"|"does not match regex") negative="true" ;; esac

    case "$name" in
        "Application Title")
            if [[ "$negative" == "true" ]]; then
                echo "**${label}** must not be installed on this Mac."
            elif [[ "$note" == "install failed" ]]; then
                echo "**${label}** is missing and the automatic installation failed."
            else
                echo "**${label}** is missing."
            fi ;;
        "Configuration Profile")
            if [[ "$negative" == "true" ]]; then
                echo "Configuration profile **${value}** must not be installed."
            else
                echo "Configuration profile **${value}** is missing."
            fi ;;
        "FileVault 2 Status"|"FileVault 2 Partition Encryption State")
            echo "**FileVault** disk encryption is turned off." ;;
        "Operating System Version")
            local osPhrase="${type} ${value}"
            case "$type" in
                "greater than or equal") osPhrase="${value} or later" ;;
                "greater than"|"more than") osPhrase="later than ${value}" ;;
                "less than or equal") osPhrase="${value} or earlier" ;;
                "less than") osPhrase="earlier than ${value}" ;;
                "is") osPhrase="exactly ${value}" ;;
            esac
            echo "**macOS** must be ${osPhrase} (this computer runs $(sw_vers -productVersion))." ;;
        *)
            echo "Requirement not met: **${name}** ${type} ${value}." ;;
    esac
}

# --- Fixed checks ------------------------------------------------------------

waitForAppBundle() {
    local appPath="$1" i
    for ((i=1; i<=APP_WAIT_ATTEMPTS; i++)); do
        [[ -d "$appPath" ]] && return 0
        sleep "$APP_WAIT_INTERVAL"
    done
    return 1
}

checkEntraRegistration() {
    dialog_cmd "progresstext: Checking Entra ID registration…"
    local aadId
    if [[ "$SIMULATION" == "true" ]]; then
        sleep 1
        [[ "$SIM_ENTRA" == "fail" ]] && entraStatus="bad" || entraStatus="good"
        echo "[SIMULATION] Entra ID status: ${entraStatus}"
        advanceProgress
        return
    fi
    aadId=$(defaults read "/Users/$loggedInUser/Library/Preferences/com.jamf.management.jamfAAD.plist" have_an_Azure_id 2>/dev/null)
    if [[ "$aadId" == "1" ]]; then
        echo "Entra ID status - Registered"
        entraStatus="good"
    else
        echo "Entra ID status - Not registered"
        entraStatus="bad"
    fi
    advanceProgress
}

checkCompanyPortal() {
    dialog_cmd "progresstext: Checking Company Portal…"
    if [[ "$SIMULATION" == "true" ]]; then
        sleep 1
        case "$SIM_COMPANY_PORTAL" in
            fixed)
                cpStatus="good"
                FIXED_ITEMS+=("**Company Portal** was missing and has been installed") ;;
            fail)
                cpStatus="bad" ;;
            installfail)
                cpStatus="bad"; cpNote="install failed" ;;
            *)
                cpStatus="good" ;;
        esac
        echo "[SIMULATION] Company Portal (${SIM_COMPANY_PORTAL}): ${cpStatus}"
        advanceProgress
        return
    fi

    if [[ -d "$COMPANY_PORTAL_PATH" ]]; then
        echo "Company Portal is installed."
        cpStatus="good"
    elif isDryRun; then
        echo "[DRY RUN] Company Portal is not installed; would install it with trigger '${COMPANY_PORTAL_INSTALL_TRIGGER}'"
    elif [[ -n "$COMPANY_PORTAL_INSTALL_TRIGGER" ]]; then
        echo "Company Portal is not installed. Attempting to install..."
        dialog_cmd "progresstext: Installing Company Portal…"
        "$JAMF_BIN" policy -event "$COMPANY_PORTAL_INSTALL_TRIGGER"
        if waitForAppBundle "$COMPANY_PORTAL_PATH"; then
            echo "Company Portal installation completed."
            cpStatus="good"
            NEED_RECON="true"
            FIXED_ITEMS+=("**Company Portal** was missing and has been installed")
        else
            echo "Attempt to install Company Portal has failed"
            cpNote="install failed"
        fi
    else
        echo "Company Portal is not installed and no install trigger is configured"
    fi
    advanceProgress
}

checkPlatformSSO() {
    dialog_cmd "progresstext: Checking Platform SSO registration…"
    local APP_SSO_BIN="/usr/bin/app-sso" psso_output
    if [[ "$SIMULATION" == "true" ]]; then
        sleep 1
        [[ "$SIM_PSSO" == "fail" ]] && pssoStatus="bad" || pssoStatus="good"
        echo "[SIMULATION] Platform SSO: ${pssoStatus}"
    elif [[ ! -x "$APP_SSO_BIN" ]]; then
        echo "Platform SSO: app-sso binary not available"
        pssoStatus="bad"
    else
        psso_output=$("$APP_SSO_BIN" platform -s 2>/dev/null)
        if echo "$psso_output" | grep -q '"registrationCompleted"[[:space:]]*:[[:space:]]*true'; then
            echo "Platform SSO: Registered"
            pssoStatus="good"
        else
            echo "Platform SSO: Not registered"
            pssoStatus="bad"
        fi
    fi
    advanceProgress
}

checkSIP() {
    [[ "$CHECK_SIP" == "true" ]] || return 0
    dialog_cmd "progresstext: Checking System Integrity Protection…"
    local sipOutput

    if [[ "$SIMULATION" == "true" ]]; then
        sleep 1
        [[ "$SIM_SIP" == "fail" ]] && sipStatus="bad" || sipStatus="good"
        echo "[SIMULATION] SIP: ${sipStatus}"
    else
        sipOutput=$(/usr/bin/csrutil status 2>/dev/null)
        # Anything other than a plain "enabled." (for example a custom configuration) fails
        if [[ "$sipOutput" == *"status: enabled." ]]; then
            echo "SIP is enabled."
            sipStatus="good"
        else
            echo "SIP is NOT fully enabled: ${sipOutput//$'\n'/ }"
            sipStatus="bad"
        fi
    fi
    advanceProgress
}

# --- Result dialog -----------------------------------------------------------

showResult() {
    local idx item issueText="" fixedText="" hintText="" supportText="" message icon lines height
    local -a issues

    dialog_cmd "quit:"
    sleep 1
    rm -f "$DIALOG_CMD_FILE"

    # Collect everything that is not compliant
    [[ "$entraStatus" != "good" ]] && issues+=("This Mac is **not registered in Entra ID**. Please register this Mac.")
    if [[ "$cpStatus" == "bad" ]]; then
        if [[ "$cpNote" == "install failed" ]]; then
            issues+=("**Company Portal** is missing and the automatic installation failed.")
        else
            issues+=("**Company Portal** is missing.")
        fi
    fi
    [[ "$pssoStatus" == "bad" ]] && issues+=("This Mac is **not registered to Platform SSO**.")
    [[ "$sipStatus" == "bad" ]] && issues+=("${SIP_MESSAGE}")
    if ! groupIsCompliant; then
        for ((idx=1; idx<=${#CRIT_NAME}; idx++)); do
            if [[ "${CRIT_PASS[$idx]}" == "0" ]]; then
                issues+=("$(describeCriterion "$idx")")
                [[ "${CRIT_NAME[$idx]}" == "Configuration Profile" ]] && hintText="_${PROFILE_HINT}_\n\n"
            fi
        done
    fi

    # What was missing and has been fixed during this check
    for item in "${FIXED_ITEMS[@]}"; do
        fixedText+="- ${item}\n"
    done
    [[ -n "$fixedText" ]] && fixedText="### Fixed automatically\n${fixedText}\n"

    if (( ${#issues} == 0 )); then
        echo "All compliance conditions have been met locally on the device"
        echo "Triggering AAD info collection for device compliance check"
        if isDryRun; then
            echo "[DRY RUN] Skipping gatherAADInfo"
        else
            su -l "$loggedInUser" -c "/Library/Application\ Support/JAMF/Jamf.app/Contents/MacOS/Jamf\ Conditional\ Access.app/Contents/MacOS/Jamf\ Conditional\ Access gatherAADInfo"
        fi
        message="## All compliance conditions have been met\n\n${fixedText}${COMPLIANT_MESSAGE}"
        icon="$SUCCESS_ICON"
        lines=$(( ${#FIXED_ITEMS} + (${#FIXED_ITEMS} > 0 ? 2 : 0) ))
        height=$(( 390 + lines * 26 ))
    else
        for item in "${issues[@]}"; do
            issueText+="- ${item}\n"
        done
        echo "Device is non-compliant: ${#issues} issue(s)"
        # The profile hint already tells the user to contact IT support
        [[ -n "$hintText" ]] && supportText="" || supportText="${SUPPORT_MESSAGE}"
        message="## This Mac is non-compliant\n\n### What needs attention\n${issueText}\n${hintText}${fixedText}${supportText}"
        icon="$FAILURE_ICON"
        lines=$(( ${#issues} + ${#FIXED_ITEMS} + (${#FIXED_ITEMS} > 0 ? 2 : 0) + (${#hintText} > 0 ? 3 : 0) ))
        height=$(( 380 + lines * 26 ))
    fi

    (( height > 720 )) && height=720
    showDialog "$message" "$height" "$icon"
}

# ============================================================================
# MAIN
# ============================================================================

# Check if swiftDialog is installed
if [[ "$SIMULATION" == "true" ]]; then
    echo "[SIMULATION] Fake results only: no checks, no Jamf Pro API access, no changes"
elif [[ "$DRY_RUN" == "true" ]]; then
    echo "[DRY RUN] Real checks, but no installs, no inventory updates and no resets"
fi
if [[ ! -x "${DIALOG_BIN}" ]]; then
    echo "Error: swiftDialog is not installed at ${DIALOG_BIN}"
    if isDryRun; then
        echo "[DRY RUN] swiftDialog would be installed with trigger '${SWIFTDIALOG_INSTALL_TRIGGER}'; install it manually to run this mode"
        exit 1
    fi
    if [[ -z "$SWIFTDIALOG_INSTALL_TRIGGER" ]]; then
        echo "Error: SWIFTDIALOG_INSTALL_TRIGGER is not set"
        exit 1
    fi
    echo "Installing swiftDialog..."
    if "$JAMF_BIN" policy -event "$SWIFTDIALOG_INSTALL_TRIGGER"; then
        echo "swiftDialog installed successfully"
    else
        echo "Failed to install swiftDialog"
        exit 1
    fi
    if [[ ! -x "${DIALOG_BIN}" ]]; then
        echo "Error: swiftDialog installation failed"
        exit 1
    fi
fi

loggedInUser=$( scutil <<< "show State:/Users/ConsoleUser" | awk '/Name :/ && ! /loginwindow/ { print $3 }' )
if [[ -z "$loggedInUser" ]]; then
    echo "Error: No user logged in"
    exit 1
fi
loggedInUID=$(id -u "$loggedInUser")

if [[ "$SIMULATION" != "true" ]]; then
    if [[ -z "$JAMF_URL" ]]; then
        echo "Error: could not read the Jamf Pro URL from this Mac's Jamf configuration"
        exit 1
    fi
    missingSettings=()
    [[ -z "$API_CLIENT_ID" ]] && missingSettings+=("API_CLIENT_ID (or Jamf parameter \$4)")
    [[ -z "$API_CLIENT_SECRET" ]] && missingSettings+=("API_CLIENT_SECRET (or Jamf parameter \$5)")
    [[ -z "$COMPLIANCE_GROUP_NAME" ]] && missingSettings+=("COMPLIANCE_GROUP_NAME (or Jamf parameter \$6)")
    if (( ${#missingSettings} > 0 )); then
        echo "Error: required setup is incomplete (section 1 of the script). Missing: ${(j:, :)missingSettings}"
        exit 1
    fi
fi

# --- Progress dialog ---
DIALOG_CMD_FILE=$(mktemp /private/tmp/compliance_dialog.XXXXXX)
chmod 644 "$DIALOG_CMD_FILE"
trap 'rm -f "$DIALOG_CMD_FILE"' EXIT

/bin/launchctl asuser "$loggedInUID" "$DIALOG_BIN" \
    --icon "$ICON" \
    "${TITLE_ARGS[@]}" \
    --message "Checking Mac compliance. Please wait…" \
    --messagefont "size=14" \
    --progress 100 \
    --progresstext "Collecting inventory…" \
    --commandfile "$DIALOG_CMD_FILE" \
    --appearance "light" \
    --width 600 \
    --height 320 \
    --button1text "none" &
DIALOG_PID=$!
sleep 1

# --- Inventory and associated-domains reset ---
runJamf recon
if isDryRun; then
    echo "[DRY RUN] Skipping swcd / swcutil reset"
else
    killall swcd 2>/dev/null || true
    sleep 3
    if command -v swcutil &>/dev/null; then
        /bin/launchctl asuser "$loggedInUID" /usr/bin/sudo -u "$loggedInUser" swcutil reset \
            || echo "Warning: swcutil reset failed"
    else
        echo "Warning: swcutil not available; skipping associated-domains reset"
    fi
fi
advanceProgress

# --- Read the compliance smart group ---
dialog_cmd "progresstext: Reading compliance requirements…"
if [[ "$SIMULATION" == "true" ]]; then
    loadSimulatedGroup
elif ! getApiToken || ! loadComplianceGroup; then
    echo "Error: could not read compliance smart group '${COMPLIANCE_GROUP_NAME}' from Jamf Pro"
    dialog_cmd "quit:"
    sleep 1
    showDialog "## Compliance requirements could not be loaded\n\nThe compliance check could not read the compliance requirements for this Mac. ${SUPPORT_MESSAGE}" 320
    exit 1
fi
API_TOKEN=""
PROGRESS_TOTAL=$(( PROGRESS_TOTAL + ${#CRIT_NAME} ))
[[ "$CHECK_SIP" == "true" ]] && PROGRESS_TOTAL=$(( PROGRESS_TOTAL + 1 ))
advanceProgress

# --- Checks ---
checkEntraRegistration
checkCompanyPortal
checkPlatformSSO
checkSIP
checkCriteria

# Refresh inventory once if anything was installed so the smart group is re-evaluated
if [[ "$NEED_RECON" == "true" ]]; then
    dialog_cmd "progresstext: Updating inventory…"
    runJamf recon
fi

showResult
