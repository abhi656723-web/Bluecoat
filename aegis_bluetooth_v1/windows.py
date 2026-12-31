
"""Hardware-independent Windows Bluetooth discovery."""

import json
import subprocess
import platform


class BluetoothAdapter:

    def powershell(self, command):

        if platform.system() != "Windows":
            raise RuntimeError("Native Windows required")

        prefix = """
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        """

        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                prefix + command
            ],
            capture_output=True,
            encoding="utf-8-sig",
            timeout=30,
            check=True
        )

        return result.stdout.strip()

    def discover(self):

        command = r"""
        $devices = @(
            Get-PnpDevice -Class Bluetooth -PresentOnly |
            Where-Object {
                $_.InstanceId -notmatch '^(BTH|BTHENUM|BTHLE|BTHLEDEVICE|SWD)\\'
            } |
            ForEach-Object {

                $service = Get-PnpDeviceProperty `
                    -InstanceId $_.InstanceId `
                    -KeyName 'DEVPKEY_Device_Service' `
                    -ErrorAction SilentlyContinue

                $problem = Get-PnpDeviceProperty `
                    -InstanceId $_.InstanceId `
                    -KeyName 'DEVPKEY_Device_ProblemCode' `
                    -ErrorAction SilentlyContinue

                [PSCustomObject]@{
                    name = $_.FriendlyName
                    instance_id = $_.InstanceId
                    status = [string]$_.Status
                    service = $service.Data
                    problem_code = $problem.Data
                }
            }
        )

        ConvertTo-Json -InputObject $devices -Depth 4 -Compress
        """

        output = self.powershell(command)
        return json.loads(output)

    def scan_peripherals(self):

        command = r"""
        $devices = @(
            Get-PnpDevice -Class Bluetooth -PresentOnly |
            Where-Object {
                $_.InstanceId -match '^(BTHENUM|BTHLE|BTHLEDEVICE)\\'
            } |
            Select-Object FriendlyName, InstanceId, Status
        )

        ConvertTo-Json -InputObject $devices -Compress
        """

        return json.loads(self.powershell(command))


if __name__ == "__main__":

    adapter = BluetoothAdapter()

    print("\n=== BLUETOOTH ADAPTER CANDIDATES ===\n")

    devices = adapter.discover()

    if not devices:
        print("No Bluetooth adapter candidates found.")

    for device in devices:
        print(json.dumps(device, indent=4))

    print("\n=== BLUETOOTH PERIPHERAL ENTRIES ===\n")

    for device in adapter.scan_peripherals():
        print(device["FriendlyName"], "|", device["Status"])
