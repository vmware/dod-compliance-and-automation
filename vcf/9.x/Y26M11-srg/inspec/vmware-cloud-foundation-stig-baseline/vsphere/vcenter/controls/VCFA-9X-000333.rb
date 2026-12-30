control 'VCFA-9X-000333' do
  title 'The VMware Cloud Foundation vCenter Server must limit membership to the "SystemConfiguration.BashShellAdministrators" Single Sign-On (SSO) group.'
  desc  "
    vCenter SSO integrates with PAM in the underlying Photon operating system so members of the \"SystemConfiguration.BashShellAdministrators\" SSO group can log on to the operating system without needing a separate account. However, even though unique SSO users log on, they are transparently using a group account named \"sso-user\" as far as Photon auditing is concerned. While the audit trail can still be traced back to the individual SSO user, it is a more involved process.

    To force accountability and nonrepudiation, the SSO group \"SystemConfiguration.BashShellAdministrators\" must be severely restricted.
  "
  desc  'rationale', ''
  desc  'check', "
    From the vSphere Client, go to Administration >> Single Sign On >> Users and Groups >> Groups.

    Click the next page arrow until the \"SystemConfiguration.BashShellAdministrators\" group appears.

    Click \"SystemConfiguration.BashShellAdministrators\".

    Review the members of the group and ensure that only authorized accounts are present.

    Note: By default the Administrator and two unique service accounts similar to \"vmware-applmgmtservice-714684a4-342f-4eff-a232-cdc21def00c2\" and \"svc-sddc-manager-vcenter-1-2493\" will be in the group and should not be removed.

    If there are any accounts present as members of SystemConfiguration.BashShellAdministrators that are not authorized, this is a finding.
  "
  desc 'fix', "
    From the vSphere Client, go to Administration >> Single Sign On >> Users and Groups >> Groups.

    Click the next page arrow until the \"SystemConfiguration.BashShellAdministrators\" group appears.

    Click \"SystemConfiguration.BashShellAdministrators\".

    Click the three vertical dots next to the name of each unauthorized account.

    Select \"Remove Member\".
  "
  impact 0.5
  tag severity: 'medium'
  tag gtitle: 'SRG-APP-000516'
  tag gid: 'V-VCFA-9X-000333'
  tag rid: 'SV-VCFA-9X-000333'
  tag stig_id: 'VCFA-9X-000333'
  tag cci: ['CCI-000366']
  tag nist: ['CM-6 b']

  vcenter_bashShellAdminUsers = input('vcenter_bashShellAdminUsers')
  vcenter_bashShellAdminGroups = input('vcenter_bashShellAdminGroups')

  groupCommand = 'Get-SsoGroup -Domain vsphere.local -Name SystemConfiguration.BashShellAdministrators | Select-Object -ExpandProperty Name'
  groupName = powercli_command(groupCommand).stdout.strip

  if groupName.nil? || groupName.empty?
    describe "No results returned from command: #{groupCommand} . Troubleshoot issue and rerun scan." do
      skip "No results returned from command: #{groupCommand} . Troubleshoot issue and rerun scan."
    end
  else
    currentUsersCommand = 'Get-SsoGroup -Domain vsphere.local -Name SystemConfiguration.BashShellAdministrators | Get-SsoPersonUser | Select-Object -ExpandProperty Name'
    currentUsersResult = powercli_command(currentUsersCommand)
    currentUsers = currentUsersResult.stdout.strip
    if currentUsers.nil? || currentUsers.empty?
      describe 'Stderr should be empty or only contain the known "no users found" SSO exception' do
        subject { currentUsersResult.stderr.to_s }
        it { should match(/\A\s*\z|Idm client exception: null/) }
      end
      describe 'No users found in SystemConfiguration.BashShellAdministrators group.' do
        subject { currentUsers }
        if currentUsers.nil?
          it { should be_nil }
        else
          it { should be_empty }
        end
      end
    else
      # Convert currentUsers to array
      currentUsers = currentUsers.gsub("\r\n", "\n").split("\n")
      # Find vmware-applmgmtservice user and add to approved user array
      applmgmtuser = currentUsers.grep(/vmware-applmgmtservice-*/)
      unless applmgmtuser.nil? || applmgmtuser.empty?
        vcenter_bashShellAdminUsers.push(applmgmtuser[0])
      end
      # Find SDDC Manager service account user and add to approved user array. Service account name is in the format svc-<SDDC Manager Name>-<vCenter Name>-<random string>. As of 9.0.1 this this be the only svc-* user in this group.
      svcsddcuser = currentUsers.grep(/svc-{1}.*-{1}.*-{1}.*/)
      unless svcsddcuser.nil? || svcsddcuser.empty?
        vcenter_bashShellAdminUsers.push(svcsddcuser[0])
      end

      currentUsers.each do |user|
        describe "The user: #{user}" do
          subject { user }
          it { should be_in vcenter_bashShellAdminUsers }
        end
      end
    end

    currentGroupsCommand = 'Get-SsoGroup -Domain vsphere.local -Name SystemConfiguration.BashShellAdministrators | Get-SsoGroup | Select-Object -ExpandProperty Name'
    currentGroupsResult = powercli_command(currentGroupsCommand)
    currentGroups = currentGroupsResult.stdout.strip
    if currentGroups.nil? || currentGroups.empty?
      describe 'Stderr should be empty or only contain the known "no groups found" SSO exception' do
        subject { currentGroupsResult.stderr.to_s }
        it { should match(/\A\s*\z|Idm client exception: null/) }
      end
      describe 'No groups found in SystemConfiguration.BashShellAdministrators group. SystemConfiguration.BashShellAdministrators' do
        subject { currentGroups }
        if currentGroups.nil?
          it { should be_nil }
        else
          it { should be_empty }
        end
      end
    else
      currentGroups.gsub("\r\n", "\n").split("\n").each do |group|
        describe "The group: #{group}" do
          subject { group }
          it { should be_in vcenter_bashShellAdminGroups }
        end
      end
    end
  end
end
