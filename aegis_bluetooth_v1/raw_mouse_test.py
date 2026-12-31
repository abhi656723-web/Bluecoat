
import ctypes as C
from ctypes import wintypes as W
from collections import Counter
import time

user32 = C.WinDLL("user32", use_last_error=True)
kernel32 = C.WinDLL("kernel32", use_last_error=True)

WM_INPUT = 0x00FF
RID_HEADER = 0x10000005
RIDI_DEVICENAME = 0x20000007
RIDEV_INPUTSINK = 0x00000100

LRESULT = C.c_ssize_t

WNDPROC = C.WINFUNCTYPE(
    LRESULT, W.HWND, W.UINT,
    W.WPARAM, W.LPARAM
)


class RAWINPUTDEVICE(C.Structure):
    _fields_ = [
        ("usUsagePage", W.USHORT),
        ("usUsage", W.USHORT),
        ("dwFlags", W.DWORD),
        ("hwndTarget", W.HWND)
    ]


class RAWINPUTHEADER(C.Structure):
    _fields_ = [
        ("dwType", W.DWORD),
        ("dwSize", W.DWORD),
        ("hDevice", W.HANDLE),
        ("wParam", W.WPARAM)
    ]


class WNDCLASS(C.Structure):
    _fields_ = [
        ("style", W.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", C.c_int),
        ("cbWndExtra", C.c_int),
        ("hInstance", W.HINSTANCE),
        ("hIcon", W.HANDLE),
        ("hCursor", W.HANDLE),
        ("hbrBackground", W.HANDLE),
        ("lpszMenuName", W.LPCWSTR),
        ("lpszClassName", W.LPCWSTR)
    ]


def bind(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = args
    return fn


get_data = bind(
    user32, "GetRawInputData", W.UINT,
    W.HANDLE, W.UINT, C.c_void_p,
    C.POINTER(W.UINT), W.UINT
)

get_info = bind(
    user32, "GetRawInputDeviceInfoW", W.UINT,
    W.HANDLE, W.UINT, C.c_void_p,
    C.POINTER(W.UINT)
)

default_proc = bind(
    user32, "DefWindowProcW", LRESULT,
    W.HWND, W.UINT, W.WPARAM, W.LPARAM
)

register_class = bind(
    user32, "RegisterClassW", W.ATOM,
    C.POINTER(WNDCLASS)
)

create_window = bind(
    user32, "CreateWindowExW", W.HWND,
    W.DWORD, W.LPCWSTR, W.LPCWSTR,
    W.DWORD, C.c_int, C.c_int,
    C.c_int, C.c_int, W.HWND,
    W.HANDLE, W.HINSTANCE, C.c_void_p
)

register_input = bind(
    user32, "RegisterRawInputDevices", W.BOOL,
    C.POINTER(RAWINPUTDEVICE), W.UINT,
    W.UINT
)

peek_message = bind(
    user32, "PeekMessageW", W.BOOL,
    C.POINTER(W.MSG), W.HWND,
    W.UINT, W.UINT, W.UINT
)

dispatch = bind(
    user32, "DispatchMessageW", LRESULT,
    C.POINTER(W.MSG)
)

get_module = bind(
    kernel32, "GetModuleHandleW",
    W.HMODULE, W.LPCWSTR
)

destroy_window = bind(
    user32, "DestroyWindow",
    W.BOOL, W.HWND
)

counts = Counter()
names = {}
recording = False


def device_name(handle):

    if not handle:
        return "UNRESOLVED SOURCE"

    size = W.UINT(0)

    result = get_info(
        handle, RIDI_DEVICENAME,
        None, C.byref(size)
    )

    if result == 0xFFFFFFFF or not size.value:
        return "UNRESOLVED SOURCE"

    buffer = C.create_unicode_buffer(size.value + 1)

    result = get_info(
        handle, RIDI_DEVICENAME,
        buffer, C.byref(size)
    )

    if result == 0xFFFFFFFF:
        return "UNRESOLVED SOURCE"

    return buffer.value


@WNDPROC
def window_proc(hwnd, message, wparam, lparam):

    if message == WM_INPUT:

        if recording:

            header = RAWINPUTHEADER()
            size = W.UINT(C.sizeof(header))

            result = get_data(
                C.c_void_p(lparam),
                RID_HEADER,
                C.byref(header),
                C.byref(size),
                C.sizeof(header)
            )

            if result == C.sizeof(header):

                if header.dwType == 0:

                    handle = header.hDevice or 0

                    if handle not in names:
                        names[handle] = device_name(handle)

                    counts[handle] += 1

        if wparam == 0:
            return default_proc(
                hwnd, message, wparam, lparam
            )

        return 0

    return default_proc(
        hwnd, message, wparam, lparam
    )


def pump():

    msg = W.MSG()

    for _ in range(500):

        if not peek_message(
            C.byref(msg), None, 0, 0, 1
        ):
            break

        dispatch(C.byref(msg))


def test(title):

    global recording

    input("\n" + title + "\nPress Enter to start...")

    recording = False

    # Discard previously queued events.
    for _ in range(5):
        pump()

    counts.clear()
    recording = True

    print("Recording mouse event counts for 10 seconds...",
          flush=True)

    deadline = time.monotonic() + 10

    while time.monotonic() < deadline:
        pump()
        time.sleep(0.005)

    recording = False

    print("\nRESULTS")

    if not counts:
        print("No raw mouse events detected.")

    for handle, count in counts.items():

        print("\nHandle:", hex(handle))
        print("Device:", names[handle])
        print("Events:", count)


def main():

    instance = get_module(None)

    wc = WNDCLASS()
    wc.lpfnWndProc = window_proc
    wc.hInstance = instance
    wc.lpszClassName = "AegisMouseDiagnostic"

    if not register_class(C.byref(wc)):
        raise C.WinError(C.get_last_error())

    hwnd = create_window(
        0, wc.lpszClassName,
        "AEGIS Mouse Diagnostic",
        0, 0, 0, 0, 0,
        None, None, instance, None
    )

    if not hwnd:
        raise C.WinError(C.get_last_error())

    try:
        device = RAWINPUTDEVICE(
            1, 2, RIDEV_INPUTSINK, hwnd
        )

        if not register_input(
            C.byref(device), 1,
            C.sizeof(device)
        ):
            raise C.WinError(C.get_last_error())

        test("TEST 1: Use ONLY the laptop touchpad.")

        test("TEST 2: Use ONLY the Bluetooth mouse.")

        print("\nDEVICE SOURCE TEST COMPLETE.")

    finally:
        destroy_window(hwnd)


if __name__ == "__main__":
    main()
