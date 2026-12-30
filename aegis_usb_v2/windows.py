"""Windows removable disk class policy adapter, not individual device disable.

Registry readback confirms configuration only, never actual file access denial.
"""
import json
import subprocess

KEY = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
VALUES = ("Deny_Read","Deny_Write","Deny_Execute")
DENY = dict.fromkeys(VALUES,1)

class WindowsAdapter:
    def __init__(self):
        import winreg
        self.reg = winreg
        self.view = winreg.KEY_WOW64_64KEY

    def snapshot(self):
        r = self.reg
        values = dict.fromkeys(VALUES)
        try:
            key = r.OpenKey(r.HKEY_LOCAL_MACHINE, KEY, 0, r.KEY_QUERY_VALUE | self.view)
        except FileNotFoundError:
            return values
        with key:
            for name in VALUES:
                try:
                    value, kind = r.QueryValueEx(key,name)
                except FileNotFoundError:
                    continue
                if kind != r.REG_DWORD:
                    raise ValueError(f"Unexpected registry value: {name}")
                values[name] = value
        return values

    def write(self, values):
        if set(values) != set(VALUES) or any(v is not None and (type(v) is not int or not 0 <= v <= 0xffffffff) for v in values.values()):
            raise ValueError("Invalid backup values")
        r = self.reg
        with r.CreateKeyEx(r.HKEY_LOCAL_MACHINE,KEY,0,r.KEY_SET_VALUE | self.view) as key:
            for name in VALUES:
                value = values[name]
                if value is None:
                    try:
                        r.DeleteValue(key,name)
                    except FileNotFoundError:
                        pass
                else:
                    r.SetValueEx(key,name,0,r.REG_DWORD,value)

    def configured(self):
        return self.snapshot() == DENY

    def scan(self):
        command = """
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $disks = @(Get-Disk -ErrorAction Stop |
          Where-Object { $_.BusType.ToString() -eq 'USB' } |
          Select-Object Number,FriendlyName,IsBoot,IsSystem)
        ConvertTo-Json -InputObject $disks -Compress
        """
        result = subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",command],
                                capture_output=True,encoding="utf-8-sig",check=True,timeout=12)
        disks = json.loads(result.stdout)
        if not isinstance(disks,list):
            raise ValueError("Unexpected disk inventory response")
        return {str(d["Number"])+":"+str(d["FriendlyName"]): d for d in disks}

    def apply(self):
        if any(d["IsBoot"] or d["IsSystem"] for d in self.scan().values()):
            raise RuntimeError("USB boot/system disk present; no policy change attempted")
        self.write(DENY)
        if not self.configured():
            raise RuntimeError("Registry policy readback mismatch")

    def restore(self, original):
        self.write(original)
        if self.snapshot() != original:
            raise RuntimeError("Original settings readback mismatch")
