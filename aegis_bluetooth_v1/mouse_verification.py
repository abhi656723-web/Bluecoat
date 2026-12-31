"""AEGIS standalone device-bound mouse verification prototype.

Windows 10/11; standard Python (ctypes + tkinter). Run outside an exam:
    python -m aegis_bluetooth_v1.mouse_verification
    python -m aegis_bluetooth_v1.mouse_verification --transport bluetooth
    python -m aegis_bluetooth_v1.mouse_verification --expected-pnp "BTHLE\\..."
    python -m aegis_bluetooth_v1.mouse_verification --self-test

This does NOT enable/disable hardware, authorize peripherals, or contact the server.
No keyboard capture, network requests, or recording to disk. The visible exercise
uses relative mouse HID actions only, and is not a genuine-hardware attestation.
"""
import argparse
from collections import deque
from dataclasses import dataclass
import ctypes as C
from ctypes import wintypes as W
import json
import math
import os
import random
import sys
import time

WM_INPUT = 0x00FF
WM_INPUT_DEVICE_CHANGE = 0x00FE
RID_INPUT = 0x10000003
RID_HEADER = 0x10000005
RIDI_DEVICENAME = 0x20000007
RIDEV_REMOVE = 0x00000001
RIDEV_INPUTSINK = 0x00000100
RIDEV_DEVNOTIFY = 0x00002000
UINT_ERROR = 0xFFFFFFFF
LEFT_DOWN = 0x0001
RIGHT_DOWN = 0x0004
WHEEL = 0x0400
MOUSE_MOVE_ABSOLUTE = 0x0001
TASK_NAMES = {
    "move": "Move the blue cursor inside the target",
    "left": "Move inside the target and LEFT click",
    "right": "Move inside the target and RIGHT click",
    "up": "Move inside the target and scroll UP",
    "down": "Move inside the target and scroll DOWN",
}


@dataclass(frozen=True)
class Device:
    handle: int
    path: str
    chain: tuple
    transport: str
    error: str = ""

    def matches(self, transport="any", expected_pnp=None):
        return (not self.error and bool(self.path) and self.handle != 0
                and self.transport in ("bluetooth", "usb")
                and (transport == "any" or self.transport == transport)
                and (not expected_pnp or expected_pnp.casefold() in
                     {x.casefold() for x in self.chain}))

    def same_source(self, other):
        return (other is not None and not other.error
                and self.handle == other.handle
                and self.path.casefold() == other.path.casefold()
                and tuple(x.casefold() for x in self.chain) ==
                    tuple(x.casefold() for x in other.chain))


def classify(chain):
    ids = tuple(s.upper() for s in chain)
    if any(s.startswith(("BTHENUM\\", "BTHLE\\", "BTHLEDEVICE\\")) for s in ids):
        return "bluetooth"
    # A USB radio is a parent of some Bluetooth peripherals, so Bluetooth
    # must be checked first. This is USB-connected, not proof of wireless/wired.
    if any(s.startswith("USB\\") for s in ids):
        # A bare Bluetooth enumerator without a mapped peripheral is ambiguous.
        if any(s.startswith("BTH\\") for s in ids):
            return "unresolved"
        return "usb"
    return "unresolved"


@dataclass(frozen=True)
class MouseEvent:
    handle: int
    dx: int = 0
    dy: int = 0
    buttons: int = 0
    wheel: int = 0
    absolute: bool = False


class Challenge:
    """Pure challenge logic; only selected device events can advance stages."""
    def __init__(self, selected_handle, width, height, rng=None, tasks=None):
        if not selected_handle or width < 220 or height < 180:
            raise ValueError("Invalid selected device or challenge area")
        self.selected_handle = selected_handle
        self.width, self.height = width, height
        self.rng = rng or random.SystemRandom()
        self.steps = list(tasks) if tasks is not None else ["move", "left", "right", "up", "down"]
        if tasks is None:
            tail = self.steps[1:]
            self.rng.shuffle(tail)
            self.steps[1:] = tail
        if not self.steps or not all(step in TASK_NAMES for step in self.steps):
            raise ValueError("Invalid challenge tasks")
        self.index = 0
        self.x, self.y = width / 2, height / 2
        self.radius = 37
        self.accepted = 0
        self.ignored = 0
        self.absolute_ignored = 0
        self.target = self.new_target()

    @property
    def complete(self):
        return self.index == len(self.steps)

    @property
    def task(self):
        return None if self.complete else self.steps[self.index]

    def new_target(self):
        margin = 48
        for _ in range(64):
            tx = self.rng.randint(margin, int(self.width) - margin)
            ty = self.rng.randint(margin, int(self.height) - margin)
            if math.hypot(tx-self.x, ty-self.y) >= 2*self.radius+25:
                return tx, ty
        # Choose a distant corner if random placement cannot find one.
        return max([(margin, margin), (self.width-margin, margin),
                    (margin, self.height-margin),
                    (self.width-margin, self.height-margin)],
                   key=lambda p: math.hypot(p[0]-self.x, p[1]-self.y))

    def feed(self, event):
        if self.complete:
            return False
        if event.handle != self.selected_handle or not event.handle:
            self.ignored += 1
            return False
        if event.absolute:
            self.absolute_ignored += 1
            return False
        self.accepted += 1
        self.x = min(self.width-1, max(0, self.x+event.dx))
        self.y = min(self.height-1, max(0, self.y+event.dy))
        inside = math.hypot(self.x-self.target[0], self.y-self.target[1]) <= self.radius
        if not inside:
            return False
        task = self.task
        ok = (
            (task == "move" and (event.dx != 0 or event.dy != 0))
            or (task == "left" and bool(event.buttons & LEFT_DOWN))
            or (task == "right" and bool(event.buttons & RIGHT_DOWN))
            or (task == "up" and bool(event.buttons & WHEEL) and event.wheel > 0)
            or (task == "down" and bool(event.buttons & WHEEL) and event.wheel < 0)
        )
        if ok:
            self.index += 1
            if not self.complete:
                self.target = self.new_target()
        return bool(ok)


# Windows ABI structures. Fixed-width integer types are important for RAWMOUSE.
class GUID(C.Structure):
    _fields_ = [("d1", C.c_uint32), ("d2", C.c_uint16),
                ("d3", C.c_uint16), ("d4", C.c_ubyte*8)]


class INTERFACE_DATA(C.Structure):
    _fields_ = [("cbSize", C.c_uint32), ("ClassGuid", GUID),
                ("Flags", C.c_uint32), ("Reserved", C.c_size_t)]


class DEVINFO_DATA(C.Structure):
    _fields_ = [("cbSize", C.c_uint32), ("ClassGuid", GUID),
                ("DevInst", C.c_uint32), ("Reserved", C.c_size_t)]


class RAWINPUTDEVICE(C.Structure):
    _fields_ = [("usUsagePage", C.c_uint16), ("usUsage", C.c_uint16),
                ("dwFlags", C.c_uint32), ("hwndTarget", C.c_void_p)]


class RAWINPUTDEVICELIST(C.Structure):
    _fields_ = [("hDevice", C.c_void_p), ("dwType", C.c_uint32)]


class RAWINPUTHEADER(C.Structure):
    _fields_ = [("dwType", C.c_uint32), ("dwSize", C.c_uint32),
                ("hDevice", C.c_void_p), ("wParam", C.c_size_t)]


class BUTTON_FIELDS(C.Structure):
    _fields_ = [("flags", C.c_uint16), ("data", C.c_uint16)]


class BUTTON_UNION(C.Union):
    _fields_ = [("all", C.c_uint32), ("split", BUTTON_FIELDS)]


class RAWMOUSE(C.Structure):
    _fields_ = [("usFlags", C.c_uint16), ("buttons", BUTTON_UNION),
                ("ulRawButtons", C.c_uint32), ("lLastX", C.c_int32),
                ("lLastY", C.c_int32), ("ulExtraInformation", C.c_uint32)]


class RAWINPUT_MOUSE(C.Structure):
    _fields_ = [("header", RAWINPUTHEADER), ("mouse", RAWMOUSE)]


def bind(dll, name, result, *args):
    f = getattr(dll, name)
    f.restype, f.argtypes = result, args
    return f


class WindowsMouse:
    def __init__(self):
        if os.name != "nt":
            raise RuntimeError("Native Windows is required for physical mouse verification.")
        self.user = C.WinDLL("user32", use_last_error=True)
        self.kernel = C.WinDLL("kernel32", use_last_error=True)
        self.setup = C.WinDLL("setupapi", use_last_error=True)
        self.cfg = C.WinDLL("cfgmgr32", use_last_error=True)
        self.events = deque()
        self.ignored = 0
        self.fault = None
        self.active = False
        self.selected_handle = 0
        self.hwnd = None
        self.instance = None
        self.atom = 0
        self.class_name = "AegisMouseVerifier_" + str(os.getpid())
        self._bind()
        self._make_window()

    def _bind(self):
        u, k, s, c = self.user, self.kernel, self.setup, self.cfg
        P = C.c_void_p
        U = C.c_uint32
        B = W.BOOL
        self.get_list = bind(u, "GetRawInputDeviceList", U, P, C.POINTER(U), U)
        self.get_info = bind(u, "GetRawInputDeviceInfoW", U, P, U, P, C.POINTER(U))
        self.get_data = bind(u, "GetRawInputData", U, P, U, P, C.POINTER(U), U)
        self.register_raw = bind(u, "RegisterRawInputDevices", B,
                                 C.POINTER(RAWINPUTDEVICE), U, U)
        self.get_foreground = bind(u, "GetForegroundWindow", P)
        self.get_pid = bind(u, "GetWindowThreadProcessId", U, P, C.POINTER(U))
        self.def_proc = bind(u, "DefWindowProcW", C.c_ssize_t, P, U,
                             C.c_size_t, C.c_ssize_t)
        self.get_module = bind(k, "GetModuleHandleW", P, W.LPCWSTR)
        self.destroy_window = bind(u, "DestroyWindow", B, P)
        self.unregister_class = bind(u, "UnregisterClassW", B, W.LPCWSTR, P)
        self.create_list = bind(s, "SetupDiCreateDeviceInfoList", P, P, P)
        self.open_interface = bind(s, "SetupDiOpenDeviceInterfaceW", B,
                                   P, W.LPCWSTR, U, C.POINTER(INTERFACE_DATA))
        self.get_details = bind(s, "SetupDiGetDeviceInterfaceDetailW", B,
                                P, C.POINTER(INTERFACE_DATA), P, U,
                                C.POINTER(U), C.POINTER(DEVINFO_DATA))
        self.destroy_list = bind(s, "SetupDiDestroyDeviceInfoList", B, P)
        self.get_id = bind(c, "CM_Get_Device_IDW", U, U, W.LPWSTR, U, U)
        self.get_parent = bind(c, "CM_Get_Parent", U, C.POINTER(U), U, U)

    def _make_window(self):
        P = C.c_void_p
        callback_type = C.WINFUNCTYPE(C.c_ssize_t, P, C.c_uint32,
                                     C.c_size_t, C.c_ssize_t)

        class WNDCLASS(C.Structure):
            _fields_ = [("style", C.c_uint32), ("proc", callback_type),
                        ("cbClsExtra", C.c_int), ("cbWndExtra", C.c_int),
                        ("hInstance", P), ("hIcon", P), ("hCursor", P),
                        ("hbrBackground", P), ("menu", W.LPCWSTR),
                        ("name", W.LPCWSTR)]

        register_class = bind(self.user, "RegisterClassW", C.c_uint16,
                              C.POINTER(WNDCLASS))
        create_window = bind(self.user, "CreateWindowExW", P, C.c_uint32,
                              W.LPCWSTR, W.LPCWSTR, C.c_uint32,
                              C.c_int, C.c_int, C.c_int, C.c_int,
                              P, P, P, P)
        self.callback = callback_type(self._window_proc)
        self.instance = self.get_module(None)
        wc = WNDCLASS()
        wc.proc = self.callback
        wc.hInstance = self.instance
        wc.name = self.class_name
        self.atom = register_class(C.byref(wc))
        if not self.atom:
            raise C.WinError(C.get_last_error())
        self.hwnd = create_window(0, self.class_name, "AEGIS Raw Input", 0,
                                  0, 0, 0, 0, None, None,
                                  self.instance, None)
        if not self.hwnd:
            err = C.get_last_error()
            self.unregister_class(self.class_name, self.instance)
            self.atom = 0
            raise C.WinError(err)

    def foreground(self):
        hwnd = self.get_foreground()
        if not hwnd:
            return False
        pid = C.c_uint32()
        return bool(self.get_pid(hwnd, C.byref(pid))) and pid.value == os.getpid()

    def _window_proc(self, hwnd, message, wparam, lparam):
        try:
            if message == WM_INPUT_DEVICE_CHANGE:
                # A removal or reattachment invalidates the selected handle.
                if self.active and int(lparam) == self.selected_handle:
                    self.fault = "Selected mouse connection changed. Restart the challenge."
                return 0
            if message == WM_INPUT:
                if self.active and self.foreground() and not self.fault:
                    # Inspect only headers for unrelated mouse sources.
                    raw_handle = C.c_void_p(lparam)
                    header = RAWINPUTHEADER()
                    n = C.c_uint32(C.sizeof(header))
                    got = self.get_data(raw_handle, RID_HEADER, C.byref(header),
                                        C.byref(n), C.sizeof(header))
                    if got != C.sizeof(header):
                        self.fault = "Raw Input header read failed."
                    elif header.dwType == 0:
                        handle = header.hDevice or 0
                        if handle != self.selected_handle or not handle:
                            self.ignored += 1
                        else:
                            self._read_mouse(raw_handle)
                if wparam == 0:
                    return self.def_proc(hwnd, message, wparam, lparam)
                return 0
            return self.def_proc(hwnd, message, wparam, lparam)
        except Exception as e:
            self.fault = "Input callback failed: " + str(e)
            return self.def_proc(hwnd, message, wparam, lparam)

    def _read_mouse(self, raw_handle):
        data = RAWINPUT_MOUSE()
        size = C.c_uint32(C.sizeof(data))
        got = self.get_data(raw_handle, RID_INPUT, C.byref(data), C.byref(size),
                            C.sizeof(RAWINPUTHEADER))
        if got == UINT_ERROR or got < C.sizeof(RAWINPUT_MOUSE):
            self.fault = "Mouse report read failed."
            return
        if data.header.dwType != 0 or data.header.hDevice != self.selected_handle:
            self.fault = "Mouse report source changed."
            return
        if len(self.events) >= 4096:
            self.fault = "Input backlog exceeded safe capacity. Retry."
            return
        m = data.mouse
        self.events.append(MouseEvent(
            int(data.header.hDevice), m.lLastX, m.lLastY,
            m.buttons.split.flags, C.c_int16(m.buttons.split.data).value,
            bool(m.usFlags & MOUSE_MOVE_ABSOLUTE)))

    def raw_handles(self):
        for _ in range(4):
            n = C.c_uint32(0)
            if self.get_list(None, C.byref(n), C.sizeof(RAWINPUTDEVICELIST)) == UINT_ERROR:
                raise C.WinError(C.get_last_error())
            if n.value == 0:
                return []
            rows = (RAWINPUTDEVICELIST * n.value)()
            got = self.get_list(rows, C.byref(n), C.sizeof(RAWINPUTDEVICELIST))
            if got == UINT_ERROR:
                continue
            return [int(rows[i].hDevice) for i in range(got)
                    if rows[i].dwType == 0 and rows[i].hDevice]
        raise RuntimeError("Device list changed repeatedly. Refresh and try again.")

    def raw_path(self, handle):
        n = C.c_uint32()
        if self.get_info(handle, RIDI_DEVICENAME, None, C.byref(n)) == UINT_ERROR or not n.value:
            raise RuntimeError("Device interface cannot be resolved.")
        buffer = C.create_unicode_buffer(n.value + 1)
        if self.get_info(handle, RIDI_DEVICENAME, buffer, C.byref(n)) == UINT_ERROR:
            raise C.WinError(C.get_last_error())
        if not buffer.value:
            raise RuntimeError("Empty raw input interface.")
        return buffer.value

    def pnp_chain(self, path):
        devset = self.create_list(None, None)
        if devset == C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        try:
            interface = INTERFACE_DATA()
            interface.cbSize = C.sizeof(interface)
            if not self.open_interface(devset, path, 0, C.byref(interface)):
                raise C.WinError(C.get_last_error())
            info = DEVINFO_DATA()
            info.cbSize = C.sizeof(info)
            needed = C.c_uint32()
            ok = self.get_details(devset, C.byref(interface), None, 0,
                                  C.byref(needed), C.byref(info))
            # Microsoft documents the optional DeviceInfoData result even
            # when the detail buffer is omitted and error 122 is returned.
            if not ok and C.get_last_error() != 122:
                raise C.WinError(C.get_last_error())
            node = info.DevInst
            chain, seen = [], set()
            while node not in seen and len(chain) < 64:
                seen.add(node)
                buffer = C.create_unicode_buffer(1024)
                result = self.get_id(node, buffer, len(buffer), 0)
                if result or not buffer.value:
                    raise RuntimeError("PnP instance lookup failed: " + str(result))
                chain.append(buffer.value)
                parent = C.c_uint32()
                if self.get_parent(C.byref(parent), node, 0):
                    break
                node = parent.value
            if not chain:
                raise RuntimeError("No PnP ancestry found.")
            return tuple(chain)
        finally:
            self.destroy_list(devset)

    def identity(self, handle):
        path = ""
        try:
            path = self.raw_path(handle)
            chain = self.pnp_chain(path)
            return Device(handle, path, chain, classify(chain))
        except Exception as e:
            return Device(handle, path, (), "unresolved", str(e))

    def inventory(self):
        return [self.identity(handle) for handle in self.raw_handles()]

    def verify_current(self, device):
        return device.handle in self.raw_handles() and device.same_source(
            self.identity(device.handle))

    def start(self, device):
        if self.active:
            raise RuntimeError("Another verification is active.")
        if not self.verify_current(device):
            raise RuntimeError("Selected mouse is no longer mapped to the same device.")
        self.events.clear()
        self.ignored = 0
        self.fault = None
        self.selected_handle = device.handle
        reg = RAWINPUTDEVICE(1, 2, RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, self.hwnd)
        if not self.register_raw(C.byref(reg), 1, C.sizeof(reg)):
            self.selected_handle = 0
            raise C.WinError(C.get_last_error())
        self.active = True

    def stop(self):
        was_active = self.active
        self.active = False
        self.selected_handle = 0
        self.events.clear()
        if was_active:
            reg = RAWINPUTDEVICE(1, 2, RIDEV_REMOVE, None)
            if not self.register_raw(C.byref(reg), 1, C.sizeof(reg)):
                print("Raw Input unregister warning:", C.get_last_error(), flush=True)

    def close(self):
        self.stop()
        if self.hwnd:
            self.destroy_window(self.hwnd)
            self.hwnd = None
        if self.atom:
            self.unregister_class(self.class_name, self.instance)
            self.atom = 0


class VerificationApp:
    def __init__(self, args):
        import tkinter as tk
        from tkinter import ttk, messagebox
        self.tk, self.ttk, self.messagebox = tk, ttk, messagebox
        self.args = args
        self.root = tk.Tk()
        self.root.title("AEGIS Peripheral Verification")
        self.root.geometry("980x650")
        self.root.minsize(750, 450)
        self.root.configure(bg="#e5e9ee")
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.bind("<Escape>", self.cancel)
        self.native = WindowsMouse()
        self.device = None
        self.game = None
        self.devices = {}
        self.pending = False
        self.result_text = tk.StringVar(value="Select a mapped external mouse.")
        self.show_inventory()

    def show_inventory(self):
        tk, ttk = self.tk, self.ttk
        self.root.attributes("-fullscreen", False)
        for w in self.root.winfo_children():
            w.destroy()
        banner = tk.Label(self.root, text="AEGIS  |  Peripheral verification",
                          fg="white", bg="#18344f", anchor="w",
                          font=("Segoe UI", 17, "bold"), padx=15, pady=11)
        banner.pack(fill="x")
        shell = ttk.Frame(self.root, padding=12)
        shell.pack(fill="both", expand=True)
        ttk.Label(shell, text="Mouse source selection",
                  font=("Segoe UI", 12, "bold")).pack(anchor="w")
        ttk.Label(shell, text="Select the USB or Bluetooth mouse to test. Unresolved devices cannot be approved.",
                  wraplength=850).pack(anchor="w", pady=(3, 6))
        self.table = ttk.Treeview(shell, columns=("transport","identity","handle","status"),
                                  show="headings", selectmode="browse", height=8)
        self.table.heading("transport", text="Transport")
        self.table.heading("identity", text="Windows device instance")
        self.table.heading("handle", text="Raw handle")
        self.table.heading("status", text="Eligibility")
        self.table.column("transport", width=105, stretch=False)
        self.table.column("identity", width=470)
        self.table.column("handle", width=110, stretch=False)
        self.table.column("status", width=125, stretch=False)
        self.table.pack(fill="both", expand=True)
        self.table.bind("<<TreeviewSelect>>", self.selection_changed)
        ttk.Label(shell, text="Device interface and PnP parent chain",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(10, 4))
        self.details = tk.Text(shell, height=9, wrap="word",
                               font=("Consolas", 10), bg="#f8fafb", relief="solid",
                               borderwidth=1, state="disabled")
        self.details.pack(fill="both", expand=True)
        row = ttk.Frame(shell)
        row.pack(fill="x", pady=(10, 4))
        ttk.Button(row, text="Refresh devices", command=self.refresh).pack(side="left")
        self.start_button = ttk.Button(row, text="Start selected mouse challenge",
                                       command=self.begin, state="disabled")
        self.start_button.pack(side="right")
        ttk.Label(shell, textvariable=self.result_text, wraplength=850).pack(anchor="w", pady=4)
        ttk.Label(shell, text="Verification only • no policy change • Esc cancels the exercise").pack(anchor="w")
        self.refresh()

    def refresh(self):
        self.devices.clear()
        self.table.delete(*self.table.get_children())
        self.start_button.state(["disabled"])
        try:
            for index, d in enumerate(self.native.inventory()):
                key = str(index)
                self.devices[key] = d
                status = "Ready" if d.matches(self.args.transport, self.args.expected_pnp) else "Not eligible"
                self.table.insert("", "end", iid=key, values=(
                    d.transport.upper(), d.chain[0] if d.chain else "Unresolved",
                    hex(d.handle), status))
            if not self.devices:
                self.result_text.set("No present raw mouse devices were discovered.")
        except Exception as e:
            self.result_text.set("Device discovery error: " + str(e))
        self.selection_changed()

    def selection_changed(self, _event=None):
        selected = self.table.selection()
        d = self.devices.get(selected[0]) if selected else None
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        if d:
            self.details.insert("end", "Transport: "+d.transport+
                                "\nInterface: "+(d.path or "Unknown")+"\n\n"+
                                "\n".join(d.chain))
            if d.error:
                self.details.insert("end", "\nMapping error: "+d.error)
            if self.args.expected_pnp:
                self.details.insert("end","\n\nRequired PnP identity: "+self.args.expected_pnp)
        self.details.configure(state="disabled")
        self.start_button.state(["!disabled"] if d and
                               d.matches(self.args.transport, self.args.expected_pnp)
                               else ["disabled"])

    def begin(self):
        selected = self.table.selection()
        d = self.devices.get(selected[0]) if selected else None
        if not d or not d.matches(self.args.transport, self.args.expected_pnp):
            return
        try:
            if not self.native.verify_current(d):
                raise RuntimeError("Selected device changed. Refresh first.")
        except Exception as e:
            self.messagebox.showerror("Device changed", str(e))
            self.refresh()
            return
        self.device, self.pending = d, True
        for w in self.root.winfo_children():
            w.destroy()
        tk = self.tk
        self.root.attributes("-fullscreen", True)
        head = tk.Frame(self.root, bg="#18344f", padx=15, pady=12)
        head.pack(fill="x")
        self.headline = tk.Label(head, text="Preparing challenge...", bg="#18344f",
                                 fg="white", font=("Segoe UI", 19, "bold"))
        self.headline.pack(side="left")
        tk.Label(head, text="Esc: cancel", bg="#18344f", fg="#f5f7f9",
                 font=("Segoe UI", 11)).pack(side="right")
        self.info = tk.Label(self.root, bg="#e5e9ee", fg="#18344f", anchor="w",
                             padx=12, pady=8, text="Only the selected mouse moves the blue cursor.")
        self.info.pack(fill="x")
        self.canvas = tk.Canvas(self.root, bg="#f8fafc", highlightthickness=0,
                                cursor="none")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.focus_set()
        self.root.after(250, self.activate)

    def activate(self):
        if not self.pending:
            return
        try:
            self.root.update_idletasks()
            self.game = Challenge(self.device.handle, self.canvas.winfo_width(),
                                  self.canvas.winfo_height())
            self.target_id = self.canvas.create_oval(0,0,0,0, width=3,
                                                     outline="#28724d", fill="#e0f1e6")
            self.pointer_id = self.canvas.create_oval(0,0,0,0, width=2,
                                                      outline="#173e67", fill="#4189c3")
            self.deadline = time.monotonic() + self.args.seconds
            self.next_check = time.monotonic() + 1.0
            self.focus_deadline = time.monotonic() + 1.0
            self.native.start(self.device)
            self.pending = False
            self.tick()
        except Exception as e:
            self.finish(False, "Cannot start verification: " + str(e))

    def tick(self):
        if not self.game:
            return
        now = time.monotonic()
        if self.native.fault:
            self.finish(False, self.native.fault)
            return
        if now >= self.deadline:
            self.finish(False, "Challenge expired.")
            return
        if not self.native.foreground() and now >= self.focus_deadline:
            self.finish(False, "Challenge window lost focus. Restart.")
            return
        if now >= self.next_check:
            try:
                if not self.native.verify_current(self.device):
                    raise RuntimeError("Selected device disappeared or its identity changed.")
            except Exception as e:
                self.finish(False, str(e))
                return
            self.next_check = now + 1.0
        while self.native.events and not self.game.complete:
            self.game.feed(self.native.events.popleft())
        if self.game.complete:
            try:
                still_current = self.native.verify_current(self.device)
            except Exception:
                still_current = False
            self.finish(still_current, "All five device-bound actions completed."
                        if still_current else "Final device identity check failed.")
            return
        g = self.game
        tx, ty = g.target
        r = g.radius
        self.canvas.coords(self.target_id, tx-r, ty-r, tx+r, ty+r)
        self.canvas.coords(self.pointer_id, g.x-8, g.y-8, g.x+8, g.y+8)
        self.headline.configure(text=f"{g.index+1}/{len(g.steps)}  |  {TASK_NAMES[g.task]}")
        self.info.configure(text=f"Accepted reports: {g.accepted}   |   "
                                 f"Other-device reports ignored: {self.native.ignored}   |   "
                                 f"Absolute reports ignored: {g.absolute_ignored}   |   "
                                 f"Time remaining: {max(0,math.ceil(self.deadline-now))} s")
        self.root.after(16, self.tick)

    def finish(self, passed, reason):
        device, game = self.device, self.game
        self.pending = False
        self.game = None
        ignored = self.native.ignored
        self.native.stop()
        if device:
            outcome = {
                "module": "mouse_verification", "transport": device.transport,
                "selected_raw_interface": device.path, "pnp_chain": list(device.chain),
                "functional_challenge": "PASS" if passed else "FAIL",
                "completed_actions": game.index if game else 0,
                "accepted_relative_reports": game.accepted if game else 0,
                "unrelated_reports_ignored": ignored,
                "absolute_reports_ignored": game.absolute_ignored if game else 0,
                "teacher_approved": False, "connection_enforcement": "NOT_IMPLEMENTED",
                "reason": reason,
            }
            print(json.dumps(outcome, indent=2), flush=True)
        self.result_text.set(("PASS — " if passed else "NOT PASSED — ") + reason +
                             " No permissions changed.")
        self.device = None
        self.show_inventory()

    def cancel(self, _event=None):
        if self.pending or self.game:
            self.finish(False, "Challenge cancelled.")

    def close(self):
        if self.pending or self.game:
            self.finish(False, "Challenge cancelled.")
        self.native.close()
        self.root.destroy()

    def run(self):
        try:
            self.root.mainloop()
        finally:
            self.native.close()


def self_test():
    assert C.sizeof(RAWMOUSE) == 24
    assert C.sizeof(RAWINPUTHEADER) == (24 if C.sizeof(C.c_void_p)==8 else 16)
    assert RAWMOUSE.buttons.offset == 4
    assert RAWMOUSE.lLastX.offset == 12
    assert classify(("HID\\THING", "BTHLE\\DEV_X", "USB\\RADIO")) == "bluetooth"
    assert classify(("HID\\THING", "USB\\DEVICE")) == "usb"
    assert classify(("HID\\THING", "BTH\\ENUM", "USB\\RADIO")) == "unresolved"
    assert classify(("HID\\THING", "ACPI\\PNP")) == "unresolved"
    d = Device(42, "path", ("HID\\THING", "USB\\DEVICE"), "usb")
    assert d.matches("usb","USB\\DEVICE") and not d.matches("bluetooth")
    assert not d.matches("usb", "USB\\OTHER")
    assert d.same_source(d)
    assert not d.same_source(Device(42,"other",d.chain,"usb"))
    g = Challenge(42,800,600,random.Random(7),["move","left","right","up","down"])
    # Outside source never controls the cursor or advances challenge.
    xy = (g.x,g.y)
    g.feed(MouseEvent(0,500,500,LEFT_DOWN))
    g.feed(MouseEvent(99,500,500,RIGHT_DOWN))
    g.feed(MouseEvent(42,500,500,LEFT_DOWN,absolute=True))
    assert (g.x,g.y) == xy and g.index == 0 and g.ignored == 2 and g.absolute_ignored == 1
    for step in ["move","left","right","up","down"]:
        dx,dy = round(g.target[0]-g.x),round(g.target[1]-g.y)
        before = g.index
        if step == "move":
            assert g.feed(MouseEvent(42,dx,dy))
        else:
            assert not g.feed(MouseEvent(42,dx,dy))
            assert not g.feed(MouseEvent(99,buttons=LEFT_DOWN|RIGHT_DOWN|WHEEL,wheel=120))
            assert g.index == before
            if step == "left":
                assert not g.feed(MouseEvent(42,buttons=RIGHT_DOWN))
                assert g.feed(MouseEvent(42,buttons=LEFT_DOWN))
            elif step == "right":
                assert g.feed(MouseEvent(42,buttons=RIGHT_DOWN))
            elif step == "up":
                assert not g.feed(MouseEvent(42,buttons=WHEEL,wheel=-120))
                assert g.feed(MouseEvent(42,buttons=WHEEL,wheel=120))
            elif step == "down":
                assert not g.feed(MouseEvent(42,buttons=WHEEL,wheel=120))
                assert g.feed(MouseEvent(42,buttons=WHEEL,wheel=-120))
        assert g.index == before+1
    assert g.complete
    print("PASS: structure sizes, transport classification, identity checks, "
          "unrelated input rejection, all five action gates.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--transport", choices=["any","usb","bluetooth"], default="any")
    p.add_argument("--expected-pnp", help="Require this exact PnP instance in the source's ancestry")
    p.add_argument("--seconds", type=int, default=90)
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        self_test()
        return
    if not 15 <= args.seconds <= 300:
        p.error("--seconds must be 15–300")
    VerificationApp(args).run()


if __name__ == "__main__":
    main()
