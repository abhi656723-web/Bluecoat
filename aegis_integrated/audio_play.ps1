# Route a generated diagnostic tone WAV to one render endpoint correlated by container ID.
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null=[Windows.Devices.Enumeration.DeviceInformation,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
$null=[Windows.Devices.Enumeration.DeviceInformationCollection,Windows.Devices.Enumeration,ContentType=WindowsRuntime]
$null=[Windows.Media.Devices.MediaDevice,Windows.Media.Devices,ContentType=WindowsRuntime]
$null=[Windows.Media.Playback.MediaPlayer,Windows.Media.Playback,ContentType=WindowsRuntime]
$null=[Windows.Media.Core.MediaSource,Windows.Media.Core,ContentType=WindowsRuntime]
$null=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$asTask=[System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {$_.Name -eq 'AsTask' -and $_.IsGenericMethodDefinition -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'} | Select-Object -First 1
if (-not $asTask) {throw 'WinRT bridge unavailable'}
function Await-Result($op,$type) {
   $task=$asTask.MakeGenericMethod($type).Invoke($null,@($op))
   if (-not $task.Wait(5000)) {throw 'WinRT operation timed out'}
   $task.GetAwaiter().GetResult()
}
$container=[Guid]::Parse($env:AEGIS_CONTAINER)
$props=[string[]]@('System.Devices.ContainerId')
$devices=@(Await-Result ([Windows.Devices.Enumeration.DeviceInformation]::FindAllAsync([Windows.Media.Devices.MediaDevice]::GetAudioRenderSelector(),$props)) ([Windows.Devices.Enumeration.DeviceInformationCollection]))
$matching=@($devices | Where-Object {
   $value=$_.Properties['System.Devices.ContainerId']
   $value -and ([Guid]::Parse([string]$value) -eq $container)
})
if (-not $matching.Count) {throw 'No audio render endpoint matched the selected Bluetooth container'}
# If multiple endpoints map to the exact same container, choose an enabled one.
$chosen=$matching | Where-Object {$_.IsEnabled} | Select-Object -First 1
if (-not $chosen) {throw 'Matching audio endpoint is unavailable'}
$player=[Windows.Media.Playback.MediaPlayer]::new()
try {
   $file=Await-Result ([Windows.Storage.StorageFile]::GetFileFromPathAsync($env:AEGIS_WAV)) ([Windows.Storage.StorageFile])
   $player.AudioDevice=$chosen
   $player.Volume=0.65
   $player.Source=[Windows.Media.Core.MediaSource]::CreateFromStorageFile($file)
   if ($player.AudioDevice.Id -ne $chosen.Id) {throw 'Audio route is not the selected endpoint'}
   $player.Play()
   $watch=[Diagnostics.Stopwatch]::StartNew()
   $maxPosition=0.0
   $duration=[double]::Parse($env:AEGIS_SECONDS,[Globalization.CultureInfo]::InvariantCulture)
   while($watch.Elapsed.TotalSeconds -lt ($duration+7)) {
       if (-not $player.AudioDevice -or $player.AudioDevice.Id -ne $chosen.Id) {throw 'Audio route changed'}
       $pos=$player.PlaybackSession.Position.TotalSeconds
       $maxPosition=[Math]::Max($maxPosition,$pos)
       if($maxPosition -ge ($duration-0.30)) {break}
       Start-Sleep -Milliseconds 100
   }
   if ($maxPosition -lt ($duration-0.30)) {throw 'Targeted playback did not complete'}
   if ($player.AudioDevice.Id -ne $chosen.Id) {throw 'Audio route changed'}
   ConvertTo-Json -InputObject @{routed=$true;endpoint=$chosen.Name;endpoint_id=$chosen.Id} -Compress
}
finally {
   $player.Pause()
   $player.Dispose()
}
