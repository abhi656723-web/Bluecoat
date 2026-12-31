# Read-only paired and connected Classic/BLE enumeration. No discovery scan initiated manually.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null=[Windows.Devices.Enumeration.DeviceInformation,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
$null=[Windows.Devices.Enumeration.DeviceInformationCollection,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
$null=[Windows.Devices.Enumeration.DeviceInformationKind,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
$null=[Windows.Devices.Bluetooth.BluetoothDevice,Windows.Devices.Bluetooth,ContentType=WindowsRuntime]
$null=[Windows.Devices.Bluetooth.BluetoothLEDevice,Windows.Devices.Bluetooth,ContentType=WindowsRuntime]
$null=[Windows.Devices.Bluetooth.BluetoothConnectionStatus,Windows.Devices.Bluetooth,ContentType=WindowsRuntime]
$asTask=[System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {$_.Name -eq 'AsTask' -and $_.IsGenericMethodDefinition -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'} | Select-Object -First 1
if (-not $asTask) { throw 'WinRT asynchronous bridge unavailable' }
function Await-Devices($operation) {
    $task=$asTask.MakeGenericMethod([Windows.Devices.Enumeration.DeviceInformationCollection]).Invoke($null,@($operation))
    if (-not $task.Wait(4000)) { throw 'Bluetooth enumeration timeout' }
    $task.GetAwaiter().GetResult()
}
function Query-Aep([string]$selector) {
    $props=[string[]]@('System.Devices.Aep.DeviceAddress')
    @(Await-Devices ([Windows.Devices.Enumeration.DeviceInformation]::FindAllAsync($selector,$props,[Windows.Devices.Enumeration.DeviceInformationKind]::AssociationEndpoint)))
}
function Address-Of($entry) {
    $address=([string]$entry.Properties['System.Devices.Aep.DeviceAddress']) -replace '[:-]',''
    if ($address -notmatch '^[0-9a-fA-F]{12}$') { throw 'A Bluetooth endpoint has an unresolved address' }
    $address.ToUpperInvariant()
}
$connected=@()
$paired=@()
$cs=[Windows.Devices.Bluetooth.BluetoothConnectionStatus]::Connected
foreach ($selector in @([Windows.Devices.Bluetooth.BluetoothDevice]::GetDeviceSelectorFromConnectionStatus($cs),[Windows.Devices.Bluetooth.BluetoothLEDevice]::GetDeviceSelectorFromConnectionStatus($cs))) {
    foreach ($d in (Query-Aep $selector)) { $connected += (Address-Of $d) }
}
foreach ($selector in @([Windows.Devices.Bluetooth.BluetoothDevice]::GetDeviceSelectorFromPairingState($true),[Windows.Devices.Bluetooth.BluetoothLEDevice]::GetDeviceSelectorFromPairingState($true))) {
    foreach ($d in (Query-Aep $selector)) { $paired += (Address-Of $d) }
}
$connected=@($connected | Sort-Object -Unique)
$paired=@($paired | Sort-Object -Unique)
$peripherals=@(Get-PnpDevice -Class Bluetooth -PresentOnly -ErrorAction SilentlyContinue | ForEach-Object {
    # This device-instance convention is a correlation heuristic, not proof.
    if ($_.InstanceId -match '^(BTHENUM|BTHLE)\\DEV_([0-9a-fA-F]{12})(\\|$)') {
       $addr=$Matches[2].ToUpperInvariant()
       $c=Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_ContainerId' -ErrorAction SilentlyContinue
       [pscustomobject]@{name=$_.FriendlyName;pnp_id=$_.InstanceId;address=$addr;container=[string]$c.Data;connected=[bool]($connected -contains $addr);paired=[bool]($paired -contains $addr)}
    }
})
ConvertTo-Json -InputObject @{bt_ok=$true;connected=$connected;paired=$paired;peripherals=$peripherals} -Depth 6 -Compress
