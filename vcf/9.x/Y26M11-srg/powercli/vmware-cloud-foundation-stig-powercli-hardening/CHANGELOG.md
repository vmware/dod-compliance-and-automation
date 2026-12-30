# Change Log

## [VCF 9.x PowerCLI Hardening] (2026-12-30)

### Bug Fixes
- VCFA-9X-000017 - Corrected the STIG ID shown in the script output, which reported VCFA-9X-000004
- VCFA-9X-000063 - Corrected the variable name for the minimum numeric character count so it is applied to the SSO password policy
- VCFA-9X-000326 - Corrected the variable name for the NetFlow collector IP, and the revert to default workflow now sets an empty collector IP
- VCFA-9X-000334 - Corrected the taskMaxAge setting name, which was set to event.maxAge
- VCFE-9X-000239 - Changed the esxAdminsGroup environment variable to a hashtable to match how the script reads it
- VCFV-9X-000209 - Corrected the Fault Tolerance encryption property and variable names, and the revert to default workflow now compares against the default Fault Tolerance encryption setting
- Added VMware.vSphere.SsoAdmin 1.4.0 to the minimum requirements in README.md and the vCenter remediation script
- Corrected the error output in the vCenter and VM remediation scripts, which referenced an undefined $vmhost variable instead of the vCenter or VM name

## [9.x STIG Readiness Guide] (2026-11-24)

### Release Notes
- Updates to support VCF 9.1.2.0

#### ESX
- VCFE-9X-000205 - Added ft-user and lldpVim-user to the system accounts that are allowed to bypass lockdown mode
- VCFE-9X-000205 - Updated the approved user list and change counter to reset for each host so they do not carry over from the previous host
- VCFE-9X-000205 - Updated the lockdownExceptionUsers variable comment in the ESX remediation variables file to list the accounts added for each host
- VCFE-9X-000216 - Updated the revert to default workflow to use the correct defaultsettings variable name for the firewall default action
- VCFE-9X-000216 - Moved the rule so it follows the control order in the ESX remediation script
- VCFE-9X-000219, VCFE-9X-000220, VCFE-9X-000221 - Updated the skipped and error output to use Write-Message
- VMware_Cloud_Foundation_vSphere_ESX_9.X_STIG_InSpec_Runner.ps1 - Added the optional WaiverFile parameter to apply an InSpec waiver file during the audit

#### Virtual Machine
- VMware_Cloud_Foundation_vSphere_VM_9.X_STIG_InSpec_Runner.ps1 - Added the optional WaiverFile parameter to apply an InSpec waiver file during the audit

#### Helpers Module
- VMware.VCF.STIG.Helpers - Updated to 1.0.2; the startup log message now uses [System.Environment]::MachineName and UserName (with an Unknown fallback) instead of OS-specific environment variables


## [9.x STIG Readiness Guide] (2026-09-03)

### Release Notes
- Updates to support VCF 9.1.1.0


## [9.x STIG Readiness Guide] (2026-05-12)

### Release Notes
- Updates to support VCF 9.1.0


## [9.x STIG Readiness Guide] (Y25M09)

### Release Notes
- Updates to support VCF 9.0.1 and 9.0.2


## [9.x STIG Readiness Guide] (2025-06-17)

### Release Notes
- Initial release to support VCF 9.0.0.0
