# Table of contents

- [API](#api)
  - [VRPI-8X-000124 Enabling STRICT_SERVLET_COMPLIANCE breaks Diagnostic and Audit Events](#vrpi-8x-000124-enabling-strict_servlet_compliance-breaks-diagnostic-and-audit-events)
- [Application](#application)
- [Apache](#apache)
- [Casa](#casa)
- [Postgres](#postgres)
  - [POSTGRES-PROFILE Controls only apply to primary node](#postgres-profile-postgres-controls-only-apply-to-primary-node)
- [UI](#ui)
- [Photon](#photon)
  - [PHTN-40-000073, PHTN-50-000073 Commands in check and fix do not produce expected results](#phtn-40-000073phtn-50-000073-commands-in-check-and-fix-do-not-produce-expected-results)
  - [PHTN-40-000133 Require users to reauthenticate for privilege escalation](#phtn-40-000133-require-users-to-reauthenticate-for-privilege-escalation)
  - [PHTN-40-000127, PHTN-40-000237, PHTN-50-000127, PHTN-50-000237 Aide package is not available](#phtn-40-000127phtn-40-000237phtn-50-000127phtn-50-000237-aide-package-is-not-available)

# Known Issues

This document outlines known issues with the VMware Aria Operations 8 STIG content, including workarounds if known.

***NOTE: Some configurations, files or settings may be overwritten after applying system updates. These changes will vary depending on what is contained within each update. The STIG settings should always be re-assessed, and potentially re-applied, after performing an update.***

## What should I do if...

### I have additional questions about an issue listed here?

Each known issue links off to an existing GitHub issue. If you have additional questions or feedback, please comment on the issue.

### My issue is not listed here?

Please check the [open](https://github.com/vmware/dod-compliance-and-automation/issues) and [closed](https://github.com/vmware/dod-compliance-and-automation/issues?q=is%3Aissue+is%3Aclosed) issues in the issue tracker for the details of your bug. If you can't find it, or if you're not sure, open a new issue.

# Table of contents  

## API

### [VRPI-8X-000124] Enabling STRICT_SERVLET_COMPLIANCE breaks Diagnostic and Audit Events

Related issue: None

Setting "org.apache.catalina.STRICT_SERVLET_COMPLIANCE=true" in the API service's catalina.properties file has been reported to cause the Diagnostic and Audit Events functions in Aria Operations to stop working. The report was against later versions of Aria Operations 8.18 using the v1r4 content. Reverting the setting (or removing the STIG configuration) restored normal function. The setting changes the default handling of several Tomcat cookie and session behaviors, which may be incompatible with these features. The control's own discussion also warns that this setting "may break some systems".

**It is recommended that this control not be applied.** If it was already applied, revert it as described below.

**Workaround:**

- Do not apply the control. Utilize the waiver process to remove the control from the audit scope.
- If utilizing InSpec, use the "skip_control" directive in the wrapper profile (do not edit the control file itself):
  - In the file "aria/operations/8.x/v1r4-srg/inspec/vmware-aria-operations-8x-stig-inspec-baseline/controls/wrapper.rb"
  - Change the line `include_controls 'api'` to an `include_controls` block that skips the control, instructing InSpec to skip it when performing the audit:

    ```ruby
    include_controls 'apache'
    include_controls 'api' do
      # STRICT_SERVLET_COMPLIANCE breaks Diagnostic and Audit Events
      skip_control 'VRPI-8X-000124'
    end
    include_controls 'casa'
    include_controls 'vpostgres'
    include_controls 'ui'
    include_controls 'application'
    ```

- Alternatively, if utilizing InSpec, use a waiver file so that no profile content is modified:
  - Create a file named "waivers.yml" containing:

    ```yaml
    VRPI-8X-000124:
      run: false
      justification: "STRICT_SERVLET_COMPLIANCE breaks Diagnostic and Audit Events in Aria Operations."
    ```

  - Pass it when running the scan, for example:

    ```bash
    cinc-auditor exec vmware-aria-operations-8x-stig-inspec-baseline --waiver-file waivers.yml ...
    ```
- If utilizing Ansible for remediation, skip the control by running the playbook with "--skip-tags VRPI-8X-000124".
- If the control was already applied:
  - Open "/usr/lib/vmware-vcops/tomcat-enterprise/conf/catalina.properties" and remove the "org.apache.catalina.STRICT_SERVLET_COMPLIANCE=true" line (or set it to "false").
  - Restart the service with the following command:
    - systemctl restart api.service

## Application

## Apache

## Casa

## Postgres

### [POSTGRES-PROFILE] Postgres controls only apply to primary node

Related issue: none

In a clustered environment, the Postgres controls only need to be applied to the primary node running the replication service. On Data/Replica nodes, that service does not exist.

## UI

## Photon

### [PHTN-40-000073,PHTN-50-000073] Commands in check and fix do not produce expected results

Related issue: None

Running commands to check or fix permissions and file ownership on the '/var/log' directory always returns a value of 777, even after attempting to update the permissions.

**Workaround:**

- The '/var/log' entry is a symbolic link to the '/storage/log/var/log' directory, so the check needs to be performed on the underlying directory rather than on the symlink itself. This can be accomplished by any of the following methods:
  - Add a trailing slash ("/") to the directory in any commands 
    - stat -c "..." /var/log/
    - chmod 0755 /var/log/
  - Use the underlying folder instead
    - stat -c "..." /storage/log/var/log
    - chmod 0755 /storage/log/var/log
  
  
### [PHTN-40-000133] Require users to reauthenticate for privilege escalation

Related issue: None

The intent of this control is to ensure that accounts/permissions out of the box haven't been changed. The two accounts returned ("mpuser" and "admin") are both ok, as long as others are not returned. In future revisions of the STIG content for Operations (Photon 5 and later), this control has been removed.

**Workaround:**

- Utilize the waiver process to remove the control from the audit scope.
- If utilizing InSpec, include the "skip_control" directive:
  - In the file "aria/operations/8.x/v1r3-srg/inspec/vmware-aria-operations-8x-stig-inspec-baseline/controls/photon.rb"
  - Add a line for "skip_control 'PHTN-40-000133'", instructing InSpec to skip that control when performing the audit.

### [PHTN-40-000127,PHTN-40-000237,PHTN-50-000127,PHTN-50-000237] Aide package is not available

Related issue: None

The AIDE package is not available for current versions of Aria Operations. The AIDE package will be implemented in future releases. These controls should be marked 'Not Applicable' in current Aria Operations environments.
