$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
$r=ConvertFrom-Json $env:AEGIS_LAN_REQUEST
if ($r.owner -notmatch '^AEGIS-LAN-v1-[0-9a-f]{32}$') {throw 'Invalid firewall owner'}
$owner=[string]$r.owner

function Get-Owned([string]$store) {
    @(Get-NetFirewallRule -PolicyStore $store -ErrorAction Stop | Where-Object { $_.Group -eq $owner })
}
function Read-Owned([string]$store) {
    @(
        foreach ($rule in (Get-Owned $store)) {
            $addr=Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop
            $port=Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop
            $app=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop
            $svc=Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop
            $iface=Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop
            $type=Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop
            [pscustomobject]@{
               name=[string]$rule.Name; group=[string]$rule.Group; direction=[string]$rule.Direction
               enabled=[string]$rule.Enabled; action=[string]$rule.Action; profile=[string]$rule.Profile
               remote=@($addr.RemoteAddress); local=@($addr.LocalAddress)
               protocol=[string]$port.Protocol; local_port=@($port.LocalPort); remote_port=@($port.RemotePort)
               program=[string]$app.Program; package=[string]$app.Package; service=[string]$svc.Service
               iface=@($iface.InterfaceAlias); iface_type=[string]$type.InterfaceType
            }
        }
    )
}
switch ($r.op) {
 'probe' {
   $ad=@(Get-NetAdapter -ErrorAction Stop | ForEach-Object {
     [pscustomobject]@{name=$_.Name;description=$_.InterfaceDescription;status=[string]$_.Status;index=$_.ifIndex}
   })
   $ip=@(Get-NetIPAddress -ErrorAction Stop | Where-Object {$_.PrefixLength -gt 0} | ForEach-Object {
      [pscustomobject]@{address=[string]$_.IPAddress;prefix=[int]$_.PrefixLength;index=$_.InterfaceIndex}
   })
   $routes=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
       ($_.NextHop -eq '0.0.0.0' -or $_.NextHop -eq '::') -and $_.DestinationPrefix -notin @('0.0.0.0/0','::/0')
   } | ForEach-Object {$_.DestinationPrefix} | Sort-Object -Unique)
   if ($ad.Count -gt 100 -or $ip.Count -gt 256 -or $routes.Count -gt 256) {throw 'Network inventory exceeds supported bounds'}
   $dns=@(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {$_.ServerAddresses} | Where-Object {$_} | Sort-Object -Unique)
   $tcp=@();$tcpOk=$true;$tcpComplete=$true
   try {
      $all=@(Get-NetTCPConnection -ErrorAction Stop | Where-Object {$_.State -eq 'Established'})
      $tcpComplete=($all.Count -le 2000)
      $tcp=@($all | Select-Object -First 2000 | ForEach-Object {
          [pscustomobject]@{local=[string]$_.LocalAddress;local_port=[int]$_.LocalPort;remote=[string]$_.RemoteAddress;remote_port=[int]$_.RemotePort}
      })
   } catch {$tcpOk=$false;$tcpComplete=$false}
   ConvertTo-Json -InputObject @{adapters=$ad;addresses=$ip;routes=$routes;dns=$dns;tcp=$tcp;tcp_ok=$tcpOk;tcp_complete=$tcpComplete} -Depth 6 -Compress
 }
 'inspect' {
   $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
      [pscustomobject]@{name=[string]$_.Name;enabled=[string]$_.Enabled;local_rules=[string]$_.AllowLocalFirewallRules}
   })
   $services=@(Get-Service -Name BFE,MpsSvc -ErrorAction Stop | ForEach-Object {
       [pscustomobject]@{name=$_.Name;status=[string]$_.Status}
   })
   ConvertTo-Json -InputObject @{profiles=$profiles;services=$services;persistent=@(Read-Owned 'PersistentStore');active=@(Read-Owned 'ActiveStore')} -Depth 7 -Compress
 }
 'create' {
   foreach ($entry in @($r.rules)) {
      if ($entry.name -notmatch ('^'+[regex]::Escape($owner)+'-[0-9a-f]{12}-[0-9]+$')) {throw 'Invalid rule name'}
      if ($entry.direction -notin @('Inbound','Outbound')) {throw 'Invalid direction'}
      if (-not $entry.remote -or @($entry.remote).Count -gt 40 -or @($entry.remote) -contains 'Any') {throw 'Invalid remote address list'}
      New-NetFirewallRule -PolicyStore PersistentStore -Name $entry.name -DisplayName ('AEGIS LAN exam — '+$entry.direction) -Group $owner -Direction $entry.direction -Action Block -Enabled True -Profile Any -Protocol Any -RemoteAddress ([string[]]$entry.remote) -ErrorAction Stop | Out-Null
   }
   '{"ok":true}'
 }
 'remove' {
   $names=@($r.names)
   foreach ($rule in (Get-Owned 'PersistentStore')) {
      if ($names -contains $rule.Name) { $rule | Remove-NetFirewallRule -ErrorAction Stop }
   }
   '{"ok":true}'
 }
 default {throw 'Unknown AEGIS LAN operation'}
}
