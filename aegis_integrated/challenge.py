"""Student-local UI, launched by the authenticated agent, never a policy editor."""
import argparse
import ctypes as C
from ctypes import wintypes as W
import math
import os
from pathlib import Path
import random
import struct
import tempfile
import threading
import time
import wave

from aegis_usb_v2.lifecycle import atomic_json
from . import mouse_verification as mouse
from .windows import as_json, HERE

def outcome(path,passed,detail):
    atomic_json(Path(path),{"status":"PASS" if passed else "FAIL","detail":str(detail)[:500]})

class MousePopup(mouse.VerificationApp):
    def __init__(self,args):
        self.output=args.output
        self.finished=False
        super().__init__(args)
        # The default UI only activates the exact PnP-selected Bluetooth source.
        eligible=[i for i,d in self.devices.items() if d.matches("bluetooth",args.expected_pnp)]
        if len(eligible)==1:
            self.table.selection_set(eligible[0]);self.selection_changed()
            self.root.after(500,self.begin)
        elif not eligible:
            self.root.after(200,lambda:self.done(False,"Selected Bluetooth mouse not mapped to a present Raw Input source."))

    def finish(self,passed,reason):
        self.done(passed,reason)

    def done(self,passed,reason):
        if self.finished: return
        self.finished=True
        self.pending=False
        self.game=None
        self.native.close()
        outcome(self.output,passed,reason)
        self.root.destroy()

    def close(self):
        self.done(False,"Mouse challenge closed.")

class RAWKEYBOARD(C.Structure):
    _fields_=[("MakeCode",C.c_uint16),("Flags",C.c_uint16),("Reserved",C.c_uint16),
              ("VKey",C.c_uint16),("Message",C.c_uint32),("ExtraInformation",C.c_uint32)]
class RAWINPUT_KEYBOARD(C.Structure):
    _fields_=[("header",mouse.RAWINPUTHEADER),("keyboard",RAWKEYBOARD)]

class KeyCapture(mouse.WindowsMouse):
    def __init__(self):
        self.held=set()
        super().__init__()
    def raw_handles(self):
        for _ in range(4):
            n=C.c_uint32()
            if self.get_list(None,C.byref(n),C.sizeof(mouse.RAWINPUTDEVICELIST))==mouse.UINT_ERROR:
                raise C.WinError(C.get_last_error())
            if not n.value: return []
            rows=(mouse.RAWINPUTDEVICELIST*n.value)()
            got=self.get_list(rows,C.byref(n),C.sizeof(mouse.RAWINPUTDEVICELIST))
            if got!=mouse.UINT_ERROR:
                return [int(rows[i].hDevice) for i in range(got) if rows[i].dwType==1 and rows[i].hDevice]
        raise RuntimeError("Keyboard list changed. Retry.")
    def start(self,device):
        if not self.verify_current(device): raise RuntimeError("Keyboard identity changed")
        self.events.clear();self.held.clear();self.ignored=0;self.fault=None
        self.selected_handle=device.handle
        reg=mouse.RAWINPUTDEVICE(1,6,mouse.RIDEV_INPUTSINK|mouse.RIDEV_DEVNOTIFY,self.hwnd)
        if not self.register_raw(C.byref(reg),1,C.sizeof(reg)): raise C.WinError(C.get_last_error())
        self.active=True
    def stop(self):
        was=self.active
        self.active=False;self.selected_handle=0;self.events.clear();self.held.clear()
        if was:
            reg=mouse.RAWINPUTDEVICE(1,6,mouse.RIDEV_REMOVE,None)
            self.register_raw(C.byref(reg),1,C.sizeof(reg))
    def _window_proc(self,hwnd,message,wparam,lparam):
        try:
            if message==mouse.WM_INPUT_DEVICE_CHANGE:
                if self.active and int(lparam)==self.selected_handle:
                    self.fault="Selected keyboard connection changed."
                return 0
            if message==mouse.WM_INPUT:
                if self.active and self.foreground() and not self.fault:
                    header=mouse.RAWINPUTHEADER();n=C.c_uint32(C.sizeof(header));h=C.c_void_p(lparam)
                    got=self.get_data(h,mouse.RID_HEADER,C.byref(header),C.byref(n),C.sizeof(header))
                    if got!=C.sizeof(header): self.fault="Raw keyboard header failed."
                    elif header.dwType==1:
                        if not header.hDevice or header.hDevice!=self.selected_handle:
                            self.ignored+=1  # No unselected key contents read.
                        else:
                            data=RAWINPUT_KEYBOARD();size=C.c_uint32(C.sizeof(data))
                            got=self.get_data(h,mouse.RID_INPUT,C.byref(data),C.byref(size),C.sizeof(header))
                            # Header+RAWKEYBOARD may be padded; compare against actual fixed member size.
                            if got==mouse.UINT_ERROR or got<C.sizeof(header)+C.sizeof(RAWKEYBOARD) or data.header.hDevice!=self.selected_handle:
                                self.fault="Keyboard report unavailable."
                            else:
                                k=data.keyboard;v=int(k.VKey)
                                if k.Flags&1: self.held.discard(v)
                                elif v not in self.held:
                                    self.held.add(v)
                                    if len(self.events)>=512: self.fault="Keyboard event overflow."
                                    else: self.events.append(v)
                if wparam==0:return self.def_proc(hwnd,message,wparam,lparam)
                return 0
            return self.def_proc(hwnd,message,wparam,lparam)
        except Exception as e:
            self.fault=str(e)
            return self.def_proc(hwnd,message,wparam,lparam)

def keyboard_popup(args):
    import tkinter as tk
    from tkinter import ttk
    root=tk.Tk();root.title("AEGIS — keyboard verification");root.geometry("760x330")
    capture=KeyCapture()
    sequence="".join(random.SystemRandom().sample("ABCDEFGHJKLMNPQRSTUVWXYZ23456789",7))
    ds=[d for d in capture.inventory() if d.matches("bluetooth",args.expected_pnp)]
    index=0;device=None;deadline=0;finished=False;next_check=0
    tk.Label(root,text="AEGIS | Device-bound keyboard challenge",bg="#18344f",fg="white",
             font=("Segoe UI",16,"bold"),pady=12).pack(fill="x")
    hint=tk.StringVar(value="Select a keyboard belonging to the teacher-selected Bluetooth device.")
    tk.Label(root,textvariable=hint,wraplength=710,pady=8).pack()
    picker=ttk.Combobox(root,state="readonly",values=[d.chain[0] for d in ds],width=90)
    picker.pack(pady=8)
    if ds: picker.current(0)
    code=tk.Label(root,text="",font=("Consolas",28,"bold"),fg="#254b72")
    code.pack(pady=10)
    def finish(ok,why):
        nonlocal finished
        if finished:return
        finished=True;capture.close();outcome(args.output,ok,why);root.destroy()
    def tick():
        nonlocal index,next_check
        if finished:return
        now=time.monotonic()
        if capture.fault or now>=deadline or not capture.foreground():
            finish(False,capture.fault or "Keyboard challenge timed out or lost focus.");return
        if now>=next_check:
            try:
                if not capture.verify_current(device):raise RuntimeError("Keyboard disconnected.")
            except Exception as e:finish(False,str(e));return
            next_check=now+1
        while capture.events and index<len(sequence):
            v=capture.events.popleft()
            # Ignore modifier keys; compare only the visible one-time challenge.
            if v in (16,17,18,160,161,162,163,164,165):continue
            if v==ord(sequence[index]):index+=1
            else:index=0
        code.configure(text=sequence+"    "+str(index)+"/"+str(len(sequence)))
        hint.set("Only the selected keyboard counts. Other-device reports ignored: "+str(capture.ignored))
        if index==len(sequence):
            try: good=capture.verify_current(device)
            except Exception:good=False
            finish(good,"Selected keyboard completed all random key challenges." if good else "Final keyboard identity check failed.");return
        root.after(20,tick)
    def start():
        nonlocal device,deadline,next_check
        if device:return
        if not ds or picker.current()<0:finish(False,"No matching Bluetooth keyboard interface.");return
        device=ds[picker.current()]
        try:capture.start(device)
        except Exception as e:finish(False,str(e));return
        picker.configure(state="disabled");button.configure(state="disabled")
        deadline=time.monotonic()+90;next_check=time.monotonic()+1;code.focus_set()
        root.after(200,tick)
    button=ttk.Button(root,text="Start challenge",command=start);button.pack(pady=8)
    ttk.Button(root,text="Cancel",command=lambda:finish(False,"Keyboard verification cancelled.")).pack()
    root.protocol("WM_DELETE_WINDOW",lambda:finish(False,"Keyboard verification closed."))
    if len(ds)==1:root.after(500,start)
    elif not ds:root.after(300,lambda:finish(False,"No matching Bluetooth keyboard interface."))
    root.mainloop();capture.close()

def audio_popup(args):
    import tkinter as tk
    from tkinter import ttk
    root=tk.Tk();root.title("AEGIS — audio endpoint verification");root.geometry("690x360")
    answer="".join(str(random.SystemRandom().randint(1,4)) for _ in range(3))
    completed=False;finished=False;busy=False
    status=tk.StringVar(value="Wear the selected earbuds. You will hear three groups of short tones at a modest output level.")
    tk.Label(root,text="AEGIS | Selected-earbud verification",bg="#18344f",fg="white",
             font=("Segoe UI",16,"bold"),pady=12).pack(fill="x")
    tk.Label(root,textvariable=status,wraplength=640,pady=16).pack()
    entry=ttk.Entry(root,width=14,font=("Consolas",18));entry.pack(pady=8)
    entry.configure(state="disabled")
    tk.Label(root,text="Enter the number of tones in each group (three digits).").pack()
    def finish(ok,why):
        nonlocal finished
        if finished:return
        finished=True;outcome(args.output,ok,why);root.destroy()
    def synth(path):
        # Plain diagnostic beeps, not music. 16-bit mono, gentle amplitude.
        rate=16000; samples=[]
        def silence(s):samples.extend([0]*int(rate*s))
        silence(.30)
        for char in answer:
            for _ in range(int(char)):
                for i in range(int(rate*.17)):
                    fade=min(1,i/(rate*.012),(rate*.17-i)/(rate*.012))
                    samples.append(int(32767*.12*fade*math.sin(2*math.pi*600*i/rate)))
                silence(.14)
            silence(.63)
        silence(.6)
        with wave.open(str(path),"wb") as f:
            f.setnchannels(1);f.setsampwidth(2);f.setframerate(rate)
            f.writeframes(struct.pack("<"+"h"*len(samples),*samples))
        return len(samples)/rate
    # Worker communicates through one queue, not Tk from a background thread.
    import queue
    results=queue.Queue()
    def poll():
        nonlocal completed,busy
        if finished:return
        try: ok,value=results.get_nowait()
        except queue.Empty: root.after(100,poll);return
        busy=False;completed=ok
        if not ok:
            finish(False,"Audio endpoint routing failed: "+str(value));return
        status.set("Playback reported on selected endpoint: "+value.get("endpoint","matching Bluetooth endpoint")+". Enter the three counts.")
        entry.configure(state="normal");entry.focus_set();submit.configure(state="normal")
    def play():
        nonlocal busy
        if busy or completed:return
        busy=True;play_button.configure(state="disabled");status.set("Playing through the matched Bluetooth audio endpoint…")
        def worker():
            try:
                with tempfile.TemporaryDirectory(prefix="aegis_audio_") as t:
                    path=Path(t)/"diagnostic.wav";duration=synth(path)
                    val=as_json("& $env:AEGIS_SCRIPT",timeout=35,extra={"AEGIS_SCRIPT":str(HERE/"audio_play.ps1"),
                        "AEGIS_CONTAINER":args.container,"AEGIS_WAV":str(path),"AEGIS_SECONDS":str(duration)})
                    if not val.get("routed"):raise RuntimeError("No targeted playback acknowledgement")
                    results.put((True,val))
            except Exception as e:results.put((False,str(e)))
        threading.Thread(target=worker,daemon=True).start();root.after(100,poll)
    def check():
        if completed:finish(entry.get().strip()==answer,
            "Targeted endpoint playback and tone response matched." if entry.get().strip()==answer else "Incorrect tone response.")
    play_button=ttk.Button(root,text="Play verification tones",command=play);play_button.pack(pady=8)
    submit=ttk.Button(root,text="Submit response",command=check,state="disabled");submit.pack(pady=4)
    ttk.Button(root,text="Cancel",command=lambda:finish(False,"Audio verification cancelled.")).pack(pady=4)
    root.protocol("WM_DELETE_WINDOW",lambda:finish(False,"Audio verification closed."))
    root.mainloop()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--kind",choices=("mouse","keyboard","earbuds"),required=True)
    parser.add_argument("--expected-pnp",required=True)
    parser.add_argument("--container",default="")
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    args.transport="bluetooth";args.seconds=90
    try:
        if args.kind=="mouse":MousePopup(args).run()
        elif args.kind=="keyboard":keyboard_popup(args)
        elif not args.container:outcome(args.output,False,"No selected Bluetooth container identity.")
        else:audio_popup(args)
    except Exception as e:
        outcome(args.output,False,"Challenge could not run: "+str(e))

if __name__=="__main__":main()
