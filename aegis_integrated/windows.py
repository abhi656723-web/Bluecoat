"""Windows radio PnP control and read-only peripheral/LAN/USB inspection."""
import json
import os
import subprocess
from pathlib import Path
from .store import clean

HERE=Path(__file__).resolve().parent

def ps(script,timeout=15,extra=None):
    if os.name!="nt": raise RuntimeError("Native Windows required")
    prefix="$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)\n"
    args=["powershell.exe","-NoProfile","-NonInteractive","-Command",prefix+script]
    result=subprocess.run(args,env={**os.environ,**(extra or {})},capture_output=True,
                          encoding="utf-8-sig",errors="replace",timeout=timeout,check=False,
                          creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    if result.returncode:
        raise RuntimeError(clean(result.stderr.strip() or result.stdout.strip() or "PowerShell failed",450))
    return result.stdout.strip()

def as_json(script,timeout=15,extra=None):
    return json.loads(ps(script,timeout,extra))

class Radio:
    def discover(self):
        items=as_json(r"""
        $rows=@(Get-PnpDevice -PresentOnly -ErrorAction Stop |
          Where-Object { $_.Class -eq 'Bluetooth' -and $_.InstanceId -notmatch '^(BTH|BTHENUM|BTHLE|BTHLEDEVICE|SWD)\\' } |
          ForEach-Object {
            $s=Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue
            $p=Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue
            [pscustomobject]@{id=$_.InstanceId;name=$_.FriendlyName;service=$s.Data;code=$p.Data}
          })
        ConvertTo-Json -InputObject $rows -Compress
        """)
        if not isinstance(items,list): raise RuntimeError("Unexpected radio inventory")
        return {x["id"]:x for x in items}

    def change(self,id,enabled):
        cmd="Enable-PnpDevice" if enabled else "Disable-PnpDevice"
        ps(cmd+" -InstanceId $env:AEGIS_RADIO_ID -Confirm:$false -ErrorAction Stop",
           extra={"AEGIS_RADIO_ID":id})

    @staticmethod
    def supported(d): return str(d.get("service")).upper()=="BTHUSB"

def local_inventory():
    """No IP addresses, packet data, file paths or answer content."""
    return as_json(r"""
    $ad=@(Get-NetAdapter -ErrorAction Stop | Select-Object -First 40 |
      ForEach-Object {
        $pan=($_.InterfaceDescription -match 'Bluetooth|BTHPAN' -or $_.Name -match 'Bluetooth')
        [pscustomobject]@{name=$_.Name;description=$_.InterfaceDescription;status=[string]$_.Status;bluetooth_pan=[bool]$pan}
      })
    $disks=@(Get-Disk -ErrorAction Stop | Where-Object {$_.BusType.ToString() -eq 'USB'} |
      Select-Object -First 30 | ForEach-Object {
        [pscustomobject]@{name=$_.FriendlyName;number=$_.Number;system=[bool]($_.IsBoot -or $_.IsSystem)}
      })
    $transfer=[bool](Get-Process -Name fsquirt -ErrorAction SilentlyContinue)
    ConvertTo-Json -InputObject @{network=$ad;usb=$disks;fsquirt=$transfer;local_ok=$true} -Depth 5 -Compress
    """,timeout=10)

def bluetooth_inventory():
    path=str(HERE/"connections.ps1")
    val=as_json("& $env:AEGIS_SCRIPT",timeout=18,extra={"AEGIS_SCRIPT":path})
    if not isinstance(val,dict) or not val.get("bt_ok"):
        raise RuntimeError("Connected-device inventory is unavailable.")
    # Limit total report sizes. Do not silently truncate a supervised allow list.
    for k in ("peripherals","connected","paired"):
        if not isinstance(val.get(k),list) or len(val[k])>80:
            raise RuntimeError("Bluetooth inventory exceeds pilot limits or is invalid.")
    return val
