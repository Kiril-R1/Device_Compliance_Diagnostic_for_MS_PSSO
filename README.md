# Device Compliance Diagnostic for Microsoft Entra ID (Jamf Pro + Platform SSO)

A swiftDialog-based diagnostic that tells a Mac user **exactly why** their Mac is not compliant, fixes what it can, and shows the result in plain language.

![Progress dialog: Checking Mac compliance](images/progress-dialog.png)

*Live progress while the checks run.*

![Result dialog: This Mac is non-compliant, with what needs attention and what was fixed automatically](images/non-compliant-dialog.png)

*The result: what needs attention and what was fixed automatically. Screenshots taken in simulation mode.*

---

## Why this exists

When a Mac does not meet a Microsoft Entra ID Conditional Access policy (device compliance enforced by Jamf Pro), the user only sees a generic block page, for example:

> **You can't get there from here**
>
> This application contains sensitive information and can only be accessed from: Devices or client applications that meet management compliance policy.

or:

> **You don't have access to this**
>
> Your sign-in was successful but does not meet the criteria to access this resource.

Behind these pages, the sign-in log shows the error [`AADSTS53000` (DeviceNotCompliant)](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes): *"Conditional Access policy requires a compliant device, and the device isn't compliant. The user must enroll their device with an approved MDM provider like Intune."* That text is written for administrators and points to Intune, which does not help a Jamf-managed Mac. None of these messages says **what** is wrong or **how** to fix it.

That leaves two bad options:

- **The user** has no idea what to do and opens a ticket.
- **IT** has to check the Mac by hand: Is the required security agent installed? Is FileVault on? Are the right configuration profiles present? Is the macOS version high enough? Is the device registered in Entra ID, and is Platform SSO working? Each ticket costs time, and the checks are the same every time.

This script does those checks automatically and shows the answer to the user:

- It reads the **same Jamf smart group** that Jamf uses to decide compliance, so the checks always match the real policy and never drift out of date.
- It lists **what is missing** (an app, a configuration profile, FileVault, an old macOS) in plain language.
- It **installs missing apps** by itself with Jamf policy triggers and tells the user what it fixed.
- It tells the user to **contact IT** only for what it cannot fix.

The result: fewer tickets, faster fixes, and a user who knows what is going on.

---

## What it checks

| Check | Source |
|---|---|
| Requirements of your compliance smart group (apps, configuration profiles, FileVault, macOS version) | The smart group, read through the Jamf Pro API at run time |
| Entra ID registration | The JamfAAD registration state on the Mac |
| Platform SSO registration | `app-sso platform -s` |
| Company Portal | The app on disk (installed through a Jamf trigger if missing) |
| System Integrity Protection (optional, off by default) | `csrutil status`; anything other than fully enabled fails |

Smart group criteria that cannot be evaluated locally (for example *Last Inventory Update*) are logged and treated as met.

---

## How it works

```
Jamf policy (Self Service) ──► script runs on the Mac as root
  1. Shows a progress window to the logged-in user
  2. jamf recon, then resets the associated-domains cache (swcd / swcutil)
  3. Gets a Jamf API token and reads the criteria of the compliance smart group
  4. Checks Entra ID registration, Company Portal and Platform SSO
  5. Evaluates every smart group criterion on the Mac
       └─ missing app with an install trigger? ► runs jamf policy -event <trigger> and waits
  6. Runs jamf recon again only if something was installed
  7. Shows the result window:
       • compliant     ► triggers Entra info collection (gatherAADInfo) and tells the user to reboot
       • non-compliant ► lists what needs attention and what was fixed automatically
```

The and/or logic and parentheses of the smart group are honored, so the verdict matches what Jamf decides. Missing items are only listed when the group as a whole is not met.

---

## Requirements

- macOS 12 or later (the script uses `plutil -extract`), run by Jamf Pro as root with a user logged in.
- [swiftDialog](https://github.com/swiftDialog/swiftDialog). If it is missing, the script installs it with a Jamf policy trigger you configure.
- Jamf Pro with the Microsoft Entra device compliance integration, and a **compliance smart group**.
- A Jamf Pro **API client** with a role that only has the privilege **Read Smart Computer Groups**. The script uses the v3 computer-groups API, so use a recent Jamf Pro 11.x release.

---

## Step-by-step usage

A complete walkthrough from nothing to a working Self Service item. Details for each step are in [Setup](#setup).

**Admin: one-time preparation**

1. **Check the compliance smart group.** It is the smart group Jamf uses for the Microsoft Entra device compliance integration. Note its exact name.
2. **Create a read-only API client** in Jamf Pro with only the privilege *Read Smart Computer Groups*, and copy its client ID and secret ([Setup 1](#1-create-a-read-only-api-client-in-jamf-pro)).
3. **Create the install policies** for swiftDialog, Company Portal and each app your smart group requires (for example Microsoft Defender), each with a custom trigger ([Setup 2](#2-jamf-policy-triggers)).
4. **Edit section 1 of the script**: the install triggers and one `addRemediation` line per app ([Setup 3](#3-configure-the-script)).

**Admin: try it before rolling it out**

5. **Preview the dialogs with fake results.** Set `SIMULATION="true"` in section 3 and run the script on your own Mac (it needs root and a logged-in user; Jamf normally passes three values in `$1`-`$3`, so use placeholders):
   ```zsh
   sudo zsh ./device_compliance_diagnostic_for_ms_psso.sh x x x
   ```
6. **Try the real checks without changing anything.** Set `SIMULATION="false"` and `DRY_RUN="true"`, and pass the API client ID, secret and smart group name as the 4th to 6th values:
   ```zsh
   sudo zsh ./device_compliance_diagnostic_for_ms_psso.sh x x x "<client id>" "<client secret>" "<smart group name>"
   ```
   Read the output in the terminal: every criterion is listed as `Met` or `NOT met`.
7. **Set both test modes back to `"false"`** before you upload the script.

**Admin: roll it out**

8. **Add the script to Jamf Pro:** *Settings → Computer Management → Scripts → New*. Paste the script, and on the *Options* tab label parameters 4, 5 and 6 as *API client ID*, *API client secret* and *Compliance smart group name*.
9. **Create the policy:** *Computers → Policies → New*.
   - *Scripts* payload: add the script and fill in the three parameters.
   - *Scope*: the Macs that use Conditional Access.
   - *Self Service* tab: make it available in Self Service, with a clear name such as **Check my Mac's compliance**.

**User: when Microsoft blocks access**

10. The user opens **Self Service** and runs **Check my Mac's compliance**.
11. A progress window shows each check while it runs. Missing apps are installed automatically.
12. The result window then shows one of two outcomes:
    - **All requirements met:** the user is asked to reboot and try again in about 5 minutes.
    - **Not compliant:** the window lists what needs attention and what was fixed automatically, and tells the user to contact IT for anything that needs support.

**Admin: when someone reports a problem**

13. Open the policy log in Jamf Pro (*the policy → Logs*). It lists every check, for example `Met: …`, `NOT met: …` and `Attempting to install … with trigger '…'`.

---

## Setup

### 1. Create a read-only API client in Jamf Pro

1. **Settings → System → API roles and clients → API Roles → New**: create a role with only **Read Smart Computer Groups**.
2. **API Clients → New**: assign that role, enable the client, and copy the **client ID** and **client secret**.

### 2. Jamf policy triggers

Create Jamf policies with custom triggers for what the script may install, for example:

| Policy | Example trigger |
|---|---|
| Install swiftDialog | `InstallSwiftDialog` |
| Install Company Portal | `companyportalinstall` |
| Install a required app (one per app, e.g. Microsoft Defender) | `defenderinstall` |

### 3. Configure the script

Open the script. The settings at the top are split into three sections:

| Section | What it holds |
|---|---|
| **1. REQUIRED SETUP** | API client ID, secret and smart group name (or pass them as Jamf parameters, step 4), the swiftDialog and Company Portal install triggers, and the apps that may be installed automatically |
| **2. OPTIONAL SETTINGS** | Logo, icons, texts shown to the user, the optional SIP check, timing and paths. The defaults work. |
| **3. TEST MODES** | `DRY_RUN` and `SIMULATION`. Both are off by default. |

In section 1, fill in at least:

```zsh
SWIFTDIALOG_INSTALL_TRIGGER="InstallSwiftDialog"
COMPANY_PORTAL_INSTALL_TRIGGER="companyportalinstall"

# One line per app that may be installed automatically
addRemediation "Microsoft Defender.app" "defenderinstall"
```

The name in `addRemediation` must match the value of the **Application Title** criterion in your smart group exactly. Apps without a line are still checked, but never installed. Add as many lines as you need.

If a required value is missing, the script stops at the start and the log lists exactly which one.

**Optional checks (section 2):** set `CHECK_SIP="true"` to also require System Integrity Protection to be fully enabled. A Mac with SIP disabled or only partly enabled is then listed as non-compliant. The script cannot change SIP, so the user is told to contact IT. The message is the `SIP_MESSAGE` variable.

### 4. Add the script to Jamf Pro and pass three parameters

| Parameter | Value |
|---|---|
| `$4` | API client ID |
| `$5` | API client secret |
| `$6` | Exact name of the compliance smart group |

The Jamf Pro URL is not configured. The script reads it from the Mac's own Jamf enrollment.

> Jamf script parameters can appear in policy logs. This is why the API client should be read-only and limited to *Read Smart Computer Groups*.

### 5. Create the policy

Create a policy that runs the script, scoped to your Macs and offered in **Self Service**. Users can then click it when Microsoft says their device is not compliant.

---

## Supported smart group criteria

| Criterion | Evaluated by | Search types |
|---|---|---|
| Application Title | Looks for the `.app` in `/Applications` and `/System/Applications` | is, is not, has, does not have, like, not like, matches regex |
| Configuration Profile | Compares with the installed computer-level profiles (`profiles -C -v`) | same as above |
| FileVault 2 Status / FileVault 2 Partition Encryption State | `fdesetup status` | same as above |
| Operating System Version | `sw_vers -productVersion` | is, is not, greater than, less than, greater/less than or equal, like |

Anything else is logged as `Not evaluated locally` and treated as met. Configuration profiles cannot be installed by the script: a missing profile is reported and the user is told to contact IT.

---

## Test modes

Both are off by default and are set at the top of the script.

| Mode | Setting | What it does |
|---|---|---|
| **Dry run** | `DRY_RUN="true"` | Real checks on the real Mac and the real smart group (the API is still read), but nothing is changed: no installs, no inventory updates, no resets and no `gatherAADInfo`. Missing apps are reported as missing. |
| **Simulation** | `SIMULATION="true"` | Fake results to preview the dialogs. No checks, no Jamf API access, and no changes. The fake results are defined with `SIM_*` variables and `addSimCriterion` lines. If both modes are on, simulation wins. |

The screenshots at the top of this page were taken in simulation mode.

---

## Customizing the text

The wording shown to the user is in variables at the top of the script:

| Variable | Used for |
|---|---|
| `SUPPORT_MESSAGE` | Footer of the non-compliant window |
| `COMPLIANT_MESSAGE` | Text of the success window |
| `PROFILE_HINT` | Shown when a configuration profile is missing |
| `SUCCESS_ICON` / `FAILURE_ICON` | [SF Symbols](https://developer.apple.com/sf-symbols/) used by the result window |
| `COMPANY_LOGO` | Logo of the progress window (PNG, 256 x 256 px or larger) |

---

## Logging and troubleshooting

All output goes to the standard output of the Jamf policy, so you can read it in the policy log. Lines show each check, for example `Met: …`, `NOT met: …`, `Attempting to install … with trigger '…'`, and `Not evaluated locally: …`.

| Symptom | Likely cause |
|---|---|
| "Compliance requirements could not be loaded" | Wrong API client ID, secret or smart group name, or the API role is missing *Read Smart Computer Groups* |
| An app is reported missing and was never installed | No `addRemediation` line for it, or the name does not match the smart group value exactly |
| Script exits at the start | swiftDialog is not installed and `SWIFTDIALOG_INSTALL_TRIGGER` is empty, or nobody is logged in |
| Result says compliant but Microsoft still blocks | Jamf can take a few minutes to send the new state to Entra ID. The window asks the user to reboot and try again after about 5 minutes. |

---

## Author

Created by Kiril Rakov.
