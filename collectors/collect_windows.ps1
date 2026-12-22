<#
  Raw collector for a Windows host. It only reads settings, and does no cleanup:
translators/windows.py does all of that. Results go to raw\<computer name>.

  Open PowerShell as administrator, cd to this folder, then run:
      .\collect_windows.ps1

  If Windows says scripts are disabled, run these first (lasts until you close the window):
      Unblock-File .\collect_windows.ps1
      Set-ExecutionPolicy -Scope Process RemoteSigned
#>
param([string]$HostName = $env:COMPUTERNAME)
$ErrorActionPreference = 'Stop'

# Inside the inventory project, save to its raw folder. Anywhere else, save next to this script.
$project = Split-Path $PSScriptRoot -Parent
$base = if ($project -and (Test-Path (Join-Path $project 'build_database.py'))) { $project } else { $PSScriptRoot }
$out = Join-Path (Join-Path $base 'raw') $HostName
New-Item -ItemType Directory -Force -Path $out | Out-Null
$log = @()

# CSV cells hold plain text, so lists are joined with | and dates are written in full
function Text($v) {
    if ($null -eq $v) { '' }
    elseif ($v -is [datetime]) { $v.ToString('s') }
    elseif ($v -is [array]) { $v -join '|' }
    else { "$v" }
}

# Runs one command and saves the named properties. If it fails, the others still run.
function Raw($Name, $Properties, $Command) {
    $status = 'ok'; $count = 0
    try {
        $rows = @(& $Command | ForEach-Object {
            $item = $_; $row = [ordered]@{}
            foreach ($p in $Properties) { try { $row[$p] = Text $item.$p } catch { $row[$p] = '' } }
            [pscustomobject]$row
        })
        $count = $rows.Count
        if ($count) { $rows | Export-Csv (Join-Path $out "$Name.csv") -NoTypeInformation -Encoding UTF8 }
        Write-Host ('{0,-14}{1,6} rows' -f $Name, $count)
    } catch {
        $status = "failed: $($_.Exception.Message)"
        Write-Warning "$Name $status"
    }
    $script:log += [pscustomobject]@{ Name = $Name; Rows = $count; Status = $status; Collected = (Get-Date).ToString('s') }
}

# The computer
Raw 'os'         @('Caption','Version','BuildNumber','OSArchitecture','InstallDate','LastBootUpTime') { Get-CimInstance Win32_OperatingSystem }
Raw 'winver'     @('ProductName','DisplayVersion','ReleaseId','CurrentBuild','UBR') { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' }
Raw 'computer'   @('Name','Domain','Manufacturer','Model','TotalPhysicalMemory') { Get-CimInstance Win32_ComputerSystem }
Raw 'product'    @('UUID','IdentifyingNumber') { Get-CimInstance Win32_ComputerSystemProduct }
Raw 'disks'      @('DeviceID','DriveType','Size','FreeSpace') { Get-CimInstance Win32_LogicalDisk }

# Network
Raw 'adapters'   @('ifIndex','Name','InterfaceDescription','Status','MacAddress','LinkSpeed','Virtual') { Get-NetAdapter }
Raw 'addresses'  @('InterfaceIndex','InterfaceAlias','IPAddress','PrefixLength','AddressFamily','PrefixOrigin','AddressState') { Get-NetIPAddress }
Raw 'dns'        @('InterfaceIndex','InterfaceAlias','AddressFamily','ServerAddresses') { Get-DnsClientServerAddress }
Raw 'routes'     @('DestinationPrefix','NextHop','InterfaceIndex','InterfaceAlias','RouteMetric','InterfaceMetric','Protocol') { Get-NetRoute }
Raw 'tcp'        @('LocalAddress','LocalPort','RemoteAddress','RemotePort','State','OwningProcess') { Get-NetTCPConnection }
Raw 'udp'        @('LocalAddress','LocalPort','OwningProcess') { Get-NetUDPEndpoint }
Raw 'processes'  @('Id','ProcessName','Path','ProductVersion','Company') { Get-Process }

# Firewall
Raw 'fw_rules'     @('InstanceID','DisplayName','DisplayGroup','Direction','Action','Enabled','Profile') { Get-NetFirewallRule }
Raw 'fw_ports'     @('InstanceID','Protocol','LocalPort','RemotePort') { Get-NetFirewallPortFilter }
Raw 'fw_programs'  @('InstanceID','Program','Package') { Get-NetFirewallApplicationFilter }
Raw 'fw_addresses' @('InstanceID','LocalAddress','RemoteAddress') { Get-NetFirewallAddressFilter }

# Software. ExeVersion is the version stored inside the program file, when there is one.
Raw 'programs'   @('DisplayName','DisplayVersion','Publisher','InstallDate','InstallLocation','SystemComponent','ParentDisplayName','DisplayIcon','ExeVersion','PSPath') {
    Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                     'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        ForEach-Object {
            $exe = ("$($_.DisplayIcon)" -replace ',-?\d+$', '').Trim('"'); $ver = ''
            try { if ($exe -like '*.exe' -and (Test-Path -LiteralPath $exe)) { $ver = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion } } catch { }
            $_ | Add-Member -NotePropertyName ExeVersion -NotePropertyValue $ver -Force -PassThru
        }
}
Raw 'store_apps' @('Name','Version','Publisher','SignatureKind','IsFramework','InstallLocation') { Get-AppxPackage }
Raw 'hotfixes'   @('HotFixID','Description','InstalledOn','InstalledBy') { Get-HotFix }

# Services, accounts and shares
Raw 'services'   @('Name','DisplayName','StartMode','State','StartName','PathName','ProcessId') { Get-CimInstance Win32_Service }
Raw 'users'      @('Name','SID','Enabled','LastLogon','PasswordLastSet','Description') { Get-LocalUser }
Raw 'admins'     @('Name','SID','ObjectClass','PrincipalSource') { Get-LocalGroupMember -SID 'S-1-5-32-544' }
Raw 'shares'     @('Name','Path','Description') { Get-SmbShare }

# Security settings. Only whether things are on or off: no passwords, hashes or recovery keys.
Raw 'fw_profiles'  @('Name','Enabled','DefaultInboundAction','DefaultOutboundAction') { Get-NetFirewallProfile }
Raw 'defender'     @('AMRunningMode','AntivirusEnabled','RealTimeProtectionEnabled','IsTamperProtected','AntivirusSignatureLastUpdated') { Get-MpComputerStatus }
Raw 'bitlocker'    @('MountPoint','VolumeStatus','ProtectionStatus','EncryptionPercentage') { Get-BitLockerVolume }
Raw 'secure_boot'  @('Enabled') { [pscustomobject]@{ Enabled = Confirm-SecureBootUEFI } }
Raw 'tpm'          @('TpmPresent','TpmReady') { Get-Tpm }
Raw 'smb'          @('EnableSMB1Protocol','EnableSMB2Protocol','RequireSecuritySignature') { Get-SmbServerConfiguration }
Raw 'app_control'  @('CodeIntegrityPolicyEnforcementStatus','UsermodeCodeIntegrityPolicyEnforcementStatus','VirtualizationBasedSecurityStatus','SecurityServicesRunning') {
    Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard }
Raw 'script_policy' @('Scope','ExecutionPolicy') { Get-ExecutionPolicy -List }
Raw 'password_policy' @('Line') { net accounts | ForEach-Object { [pscustomobject]@{ Line = $_ } } }
Raw 'image_health' @('ImageHealthState') { Repair-WindowsImage -Online -CheckHealth }     # reports a known problem, repairs nothing
Raw 'update_times' @('LastSearchSuccessDate','LastInstallationSuccessDate') { (New-Object -ComObject Microsoft.Update.AutoUpdate).Results }

# Updates Windows already knows about. This reads its saved list, and doesn't contact Microsoft or install anything.
Raw 'waiting_updates' @('Title','KB','Severity') {
    $search = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $search.Online = $false
    $search.Search('IsInstalled=0 and IsHidden=0').Updates | ForEach-Object {
        [pscustomobject]@{ Title = $_.Title; KB = @($_.KBArticleIDs | ForEach-Object { "KB$_" }) -join ' '; Severity = $_.MsrcSeverity } }
}
# What went wrong lately: failed updates from the last 30 days, and the latest errors in the servicing log
Raw 'update_failures' @('TimeCreated','Message') {
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 20; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 30
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }      # none is good news, not an error
}
Raw 'cbs_errors' @('Line') {
    Select-String -Path "$env:windir\Logs\CBS\CBS.log" -Pattern ', Error' | Select-Object -Last 30
}

$wanted = @(
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server', 'fDenyTSConnections'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp', 'UserAuthentication'),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'EnableLUA'),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'ConsentPromptBehaviorAdmin'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server', 'Enabled'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client', 'Enabled'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'WUServer'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'DisableWindowsUpdateAccess'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'UseWUServer'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'NoAutoUpdate'),
    @('HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings', 'PauseUpdatesExpiryTime'),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending', ''),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired', ''),
    @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyEnable'),
    @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings', 'ProxyServer')
)
Raw 'registry' @('Path','Name','KeyExists','Value') {
    foreach ($w in $wanted) {
        $key = Get-Item -LiteralPath $w[0] -ErrorAction SilentlyContinue
        $value = if ($key -and $w[1]) { $key.GetValue($w[1]) }
        [pscustomobject]@{ Path = $w[0]; Name = $w[1]; KeyExists = [bool]$key; Value = "$value" -replace '//[^/@]*@', '//' }   # drops any login in a proxy address
    }
}

$log | Export-Csv (Join-Path $out '_log.csv') -NoTypeInformation -Encoding UTF8
Write-Host "Saved to $out"
