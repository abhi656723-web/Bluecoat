
import ctypes as C
from ctypes import wintypes as W

setup = C.WinDLL("setupapi", use_last_error=True)
cfg = C.WinDLL("cfgmgr32", use_last_error=True)


class GUID(C.Structure):
    _fields_ = [
        ("Data1", W.DWORD),
        ("Data2", W.WORD),
        ("Data3", W.WORD),
        ("Data4", C.c_ubyte * 8)
    ]


class DEVICE_INTERFACE_DATA(C.Structure):
    _fields_ = [
        ("cbSize", W.DWORD),
        ("InterfaceClassGuid", GUID),
        ("Flags", W.DWORD),
        ("Reserved", C.c_size_t)
    ]


class DEVINFO_DATA(C.Structure):
    _fields_ = [
        ("cbSize", W.DWORD),
        ("ClassGuid", GUID),
        ("DevInst", W.DWORD),
        ("Reserved", C.c_size_t)
    ]


def bind(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = args
    return fn


create_list = bind(
    setup, "SetupDiCreateDeviceInfoList",
    W.HANDLE, C.c_void_p, W.HWND
)

open_interface = bind(
    setup, "SetupDiOpenDeviceInterfaceW",
    W.BOOL, W.HANDLE, W.LPCWSTR,
    W.DWORD, C.POINTER(DEVICE_INTERFACE_DATA)
)

get_details = bind(
    setup, "SetupDiGetDeviceInterfaceDetailW",
    W.BOOL, W.HANDLE,
    C.POINTER(DEVICE_INTERFACE_DATA),
    C.c_void_p, W.DWORD,
    C.POINTER(W.DWORD),
    C.POINTER(DEVINFO_DATA)
)

destroy_list = bind(
    setup, "SetupDiDestroyDeviceInfoList",
    W.BOOL, W.HANDLE
)

get_id = bind(
    cfg, "CM_Get_Device_IDW",
    W.ULONG, W.DWORD,
    W.LPWSTR, W.ULONG, W.ULONG
)

get_parent = bind(
    cfg, "CM_Get_Parent",
    W.ULONG, C.POINTER(W.DWORD),
    W.DWORD, W.ULONG
)


def resolve_interface(path):

    device_set = create_list(None, None)

    if device_set == C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())

    try:

        interface = DEVICE_INTERFACE_DATA()
        interface.cbSize = C.sizeof(interface)

        if not open_interface(
            device_set,
            path,
            0,
            C.byref(interface)
        ):
            raise C.WinError(C.get_last_error())

        info = DEVINFO_DATA()
        info.cbSize = C.sizeof(info)

        required = W.DWORD()

        success = get_details(
            device_set,
            C.byref(interface),
            None,
            0,
            C.byref(required),
            C.byref(info)
        )

        if not success and C.get_last_error() != 122:
            raise C.WinError(C.get_last_error())

        return info.DevInst

    finally:
        destroy_list(device_set)


def parent_chain(devinst):

    chain = []
    seen = set()

    while devinst not in seen:

        seen.add(devinst)

        buffer = C.create_unicode_buffer(1024)

        result = get_id(
            devinst, buffer, len(buffer), 0
        )

        if result != 0:
            raise RuntimeError(
                f"Device ID lookup failed: {result}"
            )

        chain.append(buffer.value)

        parent = W.DWORD()

        result = get_parent(
            C.byref(parent), devinst, 0
        )

        if result != 0:
            break

        devinst = parent.value

    return chain


if __name__ == "__main__":

    path = input(
        "Paste the RAW INPUT device path: "
    ).strip()

    chain = parent_chain(
        resolve_interface(path)
    )

    print("\n=== DEVICE PARENT CHAIN ===\n")

    for index, device in enumerate(chain):
        print(f"{index}: {device}")

    bluetooth = [
        device for device in chain
        if device.upper().startswith(
            ("BTHENUM\\", "BTHLE\\", "BTHLEDEVICE\\")
        )
    ]

    if bluetooth:
        print("\nBLUETOOTH ANCESTOR DETECTED")

        for device in bluetooth:
            print(device)
    else:
        print("\nBLUETOOTH ASSOCIATION NOT CONFIRMED")
