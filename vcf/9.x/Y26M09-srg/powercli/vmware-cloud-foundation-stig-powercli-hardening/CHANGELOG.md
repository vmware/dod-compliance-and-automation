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

## [VCF 9.x PowerCLI Hardening] (2026-11-20)

### Bug Fixes
- Fixed `VMware_Cloud_Foundation_vSphere_ESX_9.X_STIG_Remediation.ps1`: replaced calls to undefined functions `Write-ToConsoleBlue` and `Write-ToConsoleRed` with `Write-Message` from the VMware.VCF.STIG.Helpers module. The calls were in the disabled-control and failure handling and caused a "term is not recognized" error when a control was disabled or failed.
- Updated `VMware.VCF.STIG.Helpers` to 1.0.2: the startup log message now uses `[System.Environment]::MachineName` and `UserName` (with an Unknown fallback) instead of OS-specific environment variables.
