from __future__ import annotations

from datetime import datetime
from pathlib import Path
from tkinter import BooleanVar, StringVar, filedialog, messagebox
import json
import mimetypes
import os
import queue
import shutil
import subprocess
import tempfile
import threading
import uuid
import winsound
from time import perf_counter

import cv2
import customtkinter as ctk
from PIL import Image

from admin.admin_service import AdminService
from biometric.voice import VOICE_PHRASE
from database.db import DatabaseManager
from utils.auth_service import AuthService
from utils.reports import generate_login_report
from utils.security import decrypt_file, encrypt_file


BASE_DIR = Path(__file__).resolve().parent.parent
REGISTER_STEPS = ("Account", "Face ID", "Palm", "Voice")
LOGIN_STEPS = ("Password", "Face ID", "Palm", "Voice")
MAX_LOGIN_STEP_ATTEMPTS = 3
APPEARANCE_OPTIONS = {
    "Dark": "dark",
    "Light": "light",
    "System": "system",
}
COLOR_THEME_OPTIONS = {
    "Blue": "blue",
    "Green": "green",
    "Dark Blue": "dark-blue",
}


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Multi-Factor Biometric Authentication System")
        self.geometry("1200x760")
        self.minsize(1024, 680)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.db = DatabaseManager()
        self.auth = AuthService(self.db)
        self.admin = AdminService(self.db)
        self.settings = self.db.get_settings()
        self.apply_display_theme()
        self.current_user = None
        self.current_frame = None
        self.camera_after_id = None
        self.camera_cap = None
        self.preview_image = None
        self.voice_job_id = 0
        self.last_activity = datetime.utcnow()
        self.registration_state = {}
        self.login_state = {}
        self.reenroll_state = {}
        self.admin_session = False

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.bind_all("<Any-KeyPress>", self.update_activity)
        self.bind_all("<Any-Button>", self.update_activity)

        self.show_splash()
        self.monitor_inactivity()

    def update_activity(self, _event=None):
        self.last_activity = datetime.utcnow()

    def monitor_inactivity(self):
        if self.current_user:
            idle = (datetime.utcnow() - self.last_activity).total_seconds()
            if idle > self._setting_int("session_timeout_seconds", 600):
                self.current_user = None
                messagebox.showwarning("Session Timeout", "Auto-logout due to inactivity.")
                self.show_home()
        self.after(3000, self.monitor_inactivity)

    def refresh_settings(self):
        self.settings = self.db.get_settings()
        self.auth.apply_settings(self.settings)
        self.apply_display_theme()

    def apply_display_theme(self):
        ctk.set_appearance_mode(self.settings.get("appearance_mode", "dark"))
        color_theme = self.settings.get("color_theme", "blue")
        if color_theme not in set(COLOR_THEME_OPTIONS.values()):
            color_theme = "blue"
        ctk.set_default_color_theme(color_theme)

    def _setting_int(self, key: str, default: int) -> int:
        try:
            return int(self.settings.get(key, str(default)) or default)
        except (TypeError, ValueError):
            return default

    def _setting_float(self, key: str, default: float) -> float:
        try:
            return float(self.settings.get(key, str(default)) or default)
        except (TypeError, ValueError):
            return default

    def _camera_index(self) -> int:
        return self._setting_int("camera_index", 0)

    def _windows_camera_names(self) -> list[str]:
        if os.name != "nt":
            return []
        command = (
            "Get-CimInstance Win32_PnPEntity | "
            "Where-Object { ($_.PNPClass -eq 'Camera' -or $_.PNPClass -eq 'Image') -and $_.Name } | "
            "Select-Object -ExpandProperty Name"
        )
        flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=2,
                creationflags=flags,
            )
        except Exception:
            return []
        if result.returncode != 0:
            return []
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]

    def _camera_device_options(self) -> list[tuple[str, str]]:
        names = self._windows_camera_names()
        options = []
        for index in range(4):
            name = names[index] if index < len(names) else f"Camera {index}"
            options.append((str(index), f"{index}: {name}"))
        return options

    def _retry_limit(self) -> int:
        return max(1, self._setting_int("retry_count", MAX_LOGIN_STEP_ATTEMPTS))

    def _required_login_factors(self) -> list[str]:
        policy = self.settings.get("login_policy", "password_plus_face")
        if policy == "all_factors":
            return ["face", "palm", "voice"]
        if policy == "password_plus_face_palm":
            return ["face", "palm"]
        return ["face"]

    @staticmethod
    def _factor_name(factor: str) -> str:
        return {"face": "Face ID", "palm": "Palm Gesture", "voice": "Voice Phrase"}.get(factor, factor.title())

    def stop_camera(self):
        if self.camera_after_id:
            try:
                self.after_cancel(self.camera_after_id)
            except Exception:
                pass
            self.camera_after_id = None
        if self.camera_cap:
            self.camera_cap.release()
            self.camera_cap = None

    def clear_frame(self):
        self.stop_camera()
        self.voice_job_id += 1
        if self.current_frame:
            parent_frame = getattr(self.current_frame, "_parent_frame", None)
            if parent_frame is not None:
                parent_frame.destroy()
            else:
                self.current_frame.destroy()
            self.current_frame = None
        for child in self.winfo_children():
            try:
                child.destroy()
            except Exception:
                pass

    def show_splash(self):
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=0)
        frame.pack(fill="both", expand=True)
        self.current_frame = frame

        shell = ctk.CTkFrame(frame, corner_radius=18)
        shell.pack(fill="both", expand=True, padx=48, pady=48)
        ctk.CTkLabel(shell, text="Multi-Factor Biometric Authentication", font=("Segoe UI", 34, "bold")).pack(
            pady=(150, 16)
        )
        ctk.CTkLabel(shell, text="Password, face, palm, and voice in one guided flow", font=("Segoe UI", 18)).pack()
        prog = ctk.CTkProgressBar(shell, width=520)
        prog.pack(pady=42)
        prog.start()
        self.after(1600, self.show_home)

    def show_home(self):
        self.clear_frame()
        self.admin_session = False
        self.registration_state = {}
        self.login_state = {}
        frame = ctk.CTkFrame(self, corner_radius=0)
        frame.pack(fill="both", expand=True)
        self.current_frame = frame

        top = ctk.CTkFrame(frame, corner_radius=0, height=70)
        top.pack(fill="x")
        top.pack_propagate(False)
        ctk.CTkLabel(top, text="Biometric Security Console", font=("Segoe UI", 26, "bold")).pack(
            side="left", padx=24, pady=18
        )
        ctk.CTkButton(top, text="Settings", command=self.show_display_settings).pack(side="right", padx=20, pady=16)

        body = ctk.CTkFrame(frame, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=44, pady=36)
        body.grid_columnconfigure(0, weight=1)
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)

        intro = ctk.CTkFrame(body, corner_radius=14)
        intro.grid(row=0, column=0, sticky="nsew", padx=(0, 16))
        ctk.CTkLabel(intro, text="Simple guided security", font=("Segoe UI", 32, "bold")).pack(
            anchor="w", padx=34, pady=(48, 12)
        )
        ctk.CTkLabel(
            intro,
            text=(
                "Register and log in one step at a time with device checks, "
                "and configurable biometric requirements for everyday use."
            ),
            wraplength=440,
            justify="left",
            font=("Segoe UI", 16),
        ).pack(anchor="w", padx=34, pady=(0, 28))
        for text in ("1. Device pre-check", "2. Strong password", "3. Biometric enrollment", "4. Secure dashboard"):
            ctk.CTkLabel(intro, text=text, anchor="w", font=("Segoe UI", 15)).pack(fill="x", padx=38, pady=8)

        actions = ctk.CTkFrame(body, corner_radius=14)
        actions.grid(row=0, column=1, sticky="nsew", padx=(16, 0))
        ctk.CTkLabel(actions, text="Choose an action", font=("Segoe UI", 28, "bold")).pack(pady=(64, 28))
        ctk.CTkButton(actions, text="Create New User", width=300, height=54, command=lambda: self.show_precheck("register")).pack(pady=12)
        ctk.CTkButton(actions, text="Login", width=300, height=54, command=lambda: self.show_precheck("login")).pack(pady=12)
        ctk.CTkButton(actions, text="Admin Panel", width=300, height=48, command=self.show_admin_login).pack(pady=12)

    def show_display_settings(self):
        self.refresh_settings()
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=0)
        frame.pack(fill="both", expand=True)
        self.current_frame = frame

        top = ctk.CTkFrame(frame, corner_radius=0, height=76)
        top.pack(fill="x")
        top.pack_propagate(False)
        ctk.CTkButton(top, text="Back", width=90, fg_color="transparent", border_width=1, command=self.show_home).pack(
            side="left", padx=20, pady=18
        )
        ctk.CTkLabel(top, text="Settings", font=("Segoe UI", 25, "bold")).pack(side="left", padx=8, pady=18)

        panel = ctk.CTkFrame(frame, corner_radius=12)
        panel.pack(fill="both", expand=True, padx=160, pady=70)
        ctk.CTkLabel(panel, text="Display And Device Settings", font=("Segoe UI", 28, "bold")).pack(pady=(42, 22))

        form = ctk.CTkFrame(panel, fg_color="transparent")
        form.pack(fill="x", padx=70, pady=16)
        form.grid_columnconfigure(1, weight=1)

        reverse_appearance = {value: label for label, value in APPEARANCE_OPTIONS.items()}
        reverse_color_theme = {value: label for label, value in COLOR_THEME_OPTIONS.items()}
        appearance_var = StringVar(
            value=reverse_appearance.get(self.settings.get("appearance_mode", "dark"), "Dark")
        )
        color_theme_var = StringVar(
            value=reverse_color_theme.get(self.settings.get("color_theme", "blue"), "Blue")
        )
        camera_devices = self._camera_device_options()
        camera_labels = [label for _idx, label in camera_devices]
        camera_lookup = {label: idx for idx, label in camera_devices}
        current_camera = self.settings.get("camera_index", "0")
        current_camera_label = next(
            (label for idx, label in camera_devices if idx == current_camera),
            f"{current_camera}: Camera {current_camera}",
        )
        camera_var = StringVar(value=current_camera_label)

        mic_devices = self.auth.voice.input_devices()
        mic_labels = ["System default microphone"] + [label for _idx, label in mic_devices]
        mic_lookup = {"System default microphone": ""}
        mic_lookup.update({label: idx for idx, label in mic_devices})
        current_mic = self.settings.get("microphone_index", "")
        current_mic_label = next(
            (label for idx, label in mic_devices if idx == current_mic),
            "System default microphone",
        )
        mic_var = StringVar(value=current_mic_label)

        def row(label: str, widget, index: int):
            ctk.CTkLabel(form, text=label, anchor="w").grid(row=index, column=0, sticky="w", padx=18, pady=12)
            widget.grid(row=index, column=1, sticky="ew", padx=18, pady=12)

        row(
            "Appearance",
            ctk.CTkOptionMenu(form, variable=appearance_var, values=list(APPEARANCE_OPTIONS.keys())),
            0,
        )
        row(
            "Color theme",
            ctk.CTkOptionMenu(form, variable=color_theme_var, values=list(COLOR_THEME_OPTIONS.keys())),
            1,
        )
        row(
            "Camera device name",
            ctk.CTkOptionMenu(form, variable=camera_var, values=camera_labels),
            2,
        )
        row(
            "Microphone device name",
            ctk.CTkOptionMenu(form, variable=mic_var, values=mic_labels),
            3,
        )

        status = ctk.CTkLabel(panel, text="", text_color="#4CC9F0")
        status.pack(pady=8)

        def save_display_settings():
            try:
                values = {
                    "appearance_mode": APPEARANCE_OPTIONS[appearance_var.get()],
                    "color_theme": COLOR_THEME_OPTIONS[color_theme_var.get()],
                    "camera_index": str(int(camera_lookup[camera_var.get()])),
                    "microphone_index": mic_lookup.get(mic_var.get(), ""),
                }
            except (KeyError, ValueError):
                messagebox.showerror("Settings", "Check the selected camera and microphone.")
                return
            self.db.set_settings(values)
            self.refresh_settings()
            status.configure(text="Settings saved.")
            messagebox.showinfo("Settings", "Display and device settings saved.")
            self.show_display_settings()

        button_row = ctk.CTkFrame(panel, fg_color="transparent")
        button_row.pack(pady=16)
        ctk.CTkButton(button_row, text="Save Settings", command=save_display_settings).pack(side="left", padx=8)
        ctk.CTkButton(button_row, text="Run Device Pre-check", command=lambda: self.show_precheck("login")).pack(
            side="left", padx=8
        )
        ctk.CTkButton(
            button_row,
            text="Back Home",
            fg_color="transparent",
            border_width=1,
            command=self.show_home,
        ).pack(side="left", padx=8)

    def show_precheck(self, mode: str):
        self.refresh_settings()
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=0)
        frame.pack(fill="both", expand=True)
        self.current_frame = frame

        top = ctk.CTkFrame(frame, corner_radius=0, height=76)
        top.pack(fill="x")
        top.pack_propagate(False)
        ctk.CTkButton(top, text="Back", width=90, fg_color="transparent", border_width=1, command=self.show_home).pack(
            side="left", padx=20, pady=18
        )
        ctk.CTkLabel(top, text="Device Pre-check", font=("Segoe UI", 25, "bold")).pack(side="left", padx=8, pady=18)

        panel = ctk.CTkFrame(frame, corner_radius=12)
        panel.pack(fill="both", expand=True, padx=150, pady=70)
        ctk.CTkLabel(panel, text="Camera and microphone readiness", font=("Segoe UI", 26, "bold")).pack(pady=(34, 10))
        ctk.CTkLabel(
            panel,
            text="Run a quick check before biometric capture. Warnings do not block you, but they explain what may fail.",
            font=("Segoe UI", 15),
            wraplength=720,
        ).pack(pady=(0, 18))

        results = ctk.CTkTextbox(panel, height=210, width=760)
        results.pack(padx=28, pady=12)
        results.insert("1.0", "Press Run Checks to test the selected camera and microphone.\n")
        results.configure(state="disabled")

        button_row = ctk.CTkFrame(panel, fg_color="transparent")
        button_row.pack(pady=18)
        run_btn = ctk.CTkButton(button_row, text="Run Checks", width=160)
        run_btn.pack(side="left", padx=8)
        continue_command = self.show_register if mode == "register" else self.show_login
        continue_btn = ctk.CTkButton(button_row, text="Continue", width=160, state="disabled", command=continue_command)
        continue_btn.pack(side="left", padx=8)

        def write(lines: list[str]):
            results.configure(state="normal")
            results.delete("1.0", "end")
            results.insert("1.0", "\n".join(lines))
            results.configure(state="disabled")

        def worker():
            lines = []
            camera_index = self._camera_index()
            cap = cv2.VideoCapture(camera_index)
            if not cap.isOpened():
                lines.append(f"[!] Camera {camera_index}: not available. Change the camera device in Settings.")
            else:
                ok, frame_sample = cap.read()
                cap.release()
                if not ok:
                    lines.append(f"[!] Camera {camera_index}: opened, but no frame was received.")
                else:
                    brightness = float(frame_sample.mean())
                    lines.append(f"[OK] Camera {camera_index}: frame received.")
                    if brightness < 45:
                        lines.append("[!] Lighting: too dark. Face checks may fail; add light in front of you.")
                    elif brightness > 225:
                        lines.append("[!] Lighting: very bright. Reduce glare if face capture fails.")
                    else:
                        lines.append("[OK] Lighting: usable for face capture.")
                    face_result = self.auth.face.extract_embedding(frame_sample)
                    prefix = "[OK]" if face_result.ok else "[i]"
                    lines.append(f"{prefix} Face guide: {face_result.message}")

            mic_ok, mic_message = self.auth.voice.microphone_available()
            lines.append(("[OK] " if mic_ok else "[!] ") + mic_message)
            if mic_ok:
                level_ok, level, level_msg = self.auth.voice.sample_level()
                prefix = "[OK]" if level_ok and level <= 0.08 else "[!]"
                lines.append(f"{prefix} Voice noise level {level:.4f}: {level_msg}")

            if not lines:
                lines.append("[!] No checks could be completed.")
            self.after(
                0,
                lambda: (
                    write(lines),
                    run_btn.configure(state="normal"),
                    continue_btn.configure(state="normal"),
                ),
            )

        def run_checks():
            run_btn.configure(state="disabled")
            continue_btn.configure(state="disabled")
            write(["Running checks..."])
            threading.Thread(target=worker, daemon=True).start()

        run_btn.configure(command=run_checks)

    def _wizard_page(self, title: str, subtitle: str, steps, active_index: int, back_command):
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=0)
        frame.pack(fill="both", expand=True)
        self.current_frame = frame

        top = ctk.CTkFrame(frame, corner_radius=0, height=76)
        top.pack(fill="x")
        top.pack_propagate(False)
        ctk.CTkButton(top, text="Back", width=90, fg_color="transparent", border_width=1, command=back_command).pack(
            side="left", padx=20, pady=18
        )
        ctk.CTkLabel(top, text=title, font=("Segoe UI", 25, "bold")).pack(side="left", padx=8, pady=18)

        body = ctk.CTkFrame(frame, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=34, pady=(18, 30))
        ctk.CTkLabel(body, text=subtitle, font=("Segoe UI", 15), wraplength=900, justify="left").pack(anchor="w")
        self._render_stepper(body, steps, active_index)
        return frame, body

    def _render_stepper(self, parent, steps, active_index: int):
        stepper = ctk.CTkFrame(parent, fg_color="transparent")
        stepper.pack(fill="x", pady=22)
        for idx, label in enumerate(steps):
            stepper.grid_columnconfigure(idx, weight=1)
            color = "#2CC36B" if idx < active_index else "#3B82F6" if idx == active_index else "#374151"
            text_color = "white" if idx <= active_index else "#D1D5DB"
            item = ctk.CTkFrame(stepper, fg_color="transparent")
            item.grid(row=0, column=idx, sticky="ew", padx=5)
            ctk.CTkLabel(
                item,
                text=str(idx + 1),
                width=34,
                height=34,
                corner_radius=17,
                fg_color=color,
                text_color="white",
                font=("Segoe UI", 14, "bold"),
            ).pack(side="left")
            ctk.CTkLabel(item, text=label, text_color=text_color, font=("Segoe UI", 14, "bold")).pack(
                side="left", padx=8
            )

    def _set_preview(self, label, frame):
        rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        image = Image.fromarray(rgb).resize((640, 420))
        self.preview_image = ctk.CTkImage(light_image=image, dark_image=image, size=(640, 420))
        label.configure(image=self.preview_image, text="")

    def _show_camera_step(
        self,
        title: str,
        subtitle: str,
        steps,
        active_index: int,
        required_samples: int,
        processor,
        sample_getter,
        template_builder,
        on_complete,
        back_command,
        process_every: int = 4,
        preview_decorator=None,
        min_sample_gap: float = 0.18,
    ):
        _, body = self._wizard_page(title, subtitle, steps, active_index, back_command)

        layout = ctk.CTkFrame(body, fg_color="transparent")
        layout.pack(fill="both", expand=True)
        layout.grid_columnconfigure(0, weight=3)
        layout.grid_columnconfigure(1, weight=2)
        layout.grid_rowconfigure(0, weight=1)

        preview = ctk.CTkLabel(
            layout,
            text="Camera preview will appear here",
            width=640,
            height=420,
            fg_color="#111827",
            corner_radius=10,
        )
        preview.grid(row=0, column=0, sticky="nsew", padx=(0, 20), pady=4)

        panel = ctk.CTkFrame(layout, corner_radius=12)
        panel.grid(row=0, column=1, sticky="nsew")
        capture_label = "Capture 1 clean image" if required_samples == 1 else f"Capture {required_samples} guided samples"
        ctk.CTkLabel(panel, text=capture_label, font=("Segoe UI", 22, "bold")).pack(
            anchor="w", padx=22, pady=(24, 12)
        )
        ctk.CTkLabel(
            panel,
            text="Keep the subject centered until the progress bar reaches 100 percent.",
            wraplength=330,
            justify="left",
            font=("Segoe UI", 14),
        ).pack(anchor="w", padx=22, pady=(0, 18))
        progress = ctk.CTkProgressBar(panel, width=320)
        progress.pack(anchor="w", padx=22, pady=8)
        progress.set(0)
        status = ctk.CTkLabel(panel, text="Press Start Capture when ready.", wraplength=330, justify="left")
        status.pack(anchor="w", padx=22, pady=16)

        button_row = ctk.CTkFrame(panel, fg_color="transparent")
        button_row.pack(anchor="w", padx=22, pady=14)
        start_btn = ctk.CTkButton(button_row, text="Start Capture", width=145)
        retry_btn = ctk.CTkButton(button_row, text="Retry", width=100, fg_color="transparent", border_width=1)
        start_btn.pack(side="left", padx=(0, 10))
        retry_btn.pack(side="left")

        samples = []
        state = {"frame_count": 0, "last_good_frame": None, "last_result": None, "last_sample_time": 0.0}

        def start_capture():
            self.stop_camera()
            samples.clear()
            state["frame_count"] = 0
            state["last_good_frame"] = None
            state["last_result"] = None
            state["last_sample_time"] = 0.0
            progress.set(0)
            status.configure(text="Opening camera...")
            cap = cv2.VideoCapture(self._camera_index())
            if not cap.isOpened():
                status.configure(text=f"Cannot open camera {self._camera_index()}. Check device settings and permission.")
                start_btn.configure(state="normal")
                return
            self.camera_cap = cap
            start_btn.configure(state="disabled")
            retry_btn.configure(state="normal")
            status.configure(text="Camera is live. Hold steady while the app checks the frame.")
            loop()

        def loop():
            cap = self.camera_cap
            if cap is None:
                return
            ok, frame = cap.read()
            if not ok:
                status.configure(text="Camera frame was not received. Retrying...")
                self.camera_after_id = self.after(120, loop)
                return

            frame = cv2.flip(frame, 1)
            state["frame_count"] += 1

            if state["frame_count"] % process_every == 0:
                result = processor(frame)
                state["last_result"] = result
                if result.ok:
                    sample = sample_getter(result)
                    now = perf_counter()
                    if sample and now - state["last_sample_time"] >= min_sample_gap:
                        samples.append(sample)
                        state["last_good_frame"] = frame.copy()
                        state["last_sample_time"] = now
                        progress.set(min(len(samples) / required_samples, 1))
                        status.configure(text=f"{result.message} {len(samples)} of {required_samples} collected.")
                    elif sample:
                        status.configure(text="Good alignment. Hold steady...")
                else:
                    status.configure(text=result.message)

            preview_frame = frame
            if preview_decorator:
                preview_frame = preview_decorator(
                    frame,
                    state["last_result"],
                    min(len(samples) / required_samples, 1),
                )
            self._set_preview(preview, preview_frame)

            if len(samples) >= required_samples:
                final_frame = state["last_good_frame"] if state["last_good_frame"] is not None else frame.copy()
                template = template_builder(samples)
                self.stop_camera()
                status.configure(text="Capture complete.")
                self.after(350, lambda: on_complete(template, final_frame))
                return

            self.camera_after_id = self.after(30, loop)

        start_btn.configure(command=start_capture)
        retry_btn.configure(command=start_capture)

    def _show_voice_step(self, title: str, subtitle: str, steps, active_index: int, on_success, back_command):
        _, body = self._wizard_page(title, subtitle, steps, active_index, back_command)
        panel = ctk.CTkFrame(body, corner_radius=12)
        panel.pack(fill="both", expand=True, padx=150, pady=12)

        ctk.CTkLabel(panel, text="Voice Phrase", font=("Segoe UI", 25, "bold")).pack(pady=(34, 10))
        ctk.CTkLabel(panel, text=f'"{VOICE_PHRASE}"', font=("Segoe UI", 30, "bold"), text_color="#4CC9F0").pack(
            pady=10
        )
        ctk.CTkLabel(
            panel,
            text="Press start, wait for the countdown, then speak when the screen says SPEAK NOW.",
            font=("Segoe UI", 15),
        ).pack(pady=(8, 16))
        phase = ctk.CTkLabel(panel, text="Ready", font=("Segoe UI", 18, "bold"), text_color="#A7F3D0")
        phase.pack(pady=(4, 2))
        countdown = ctk.CTkLabel(panel, text="Tap Start", font=("Segoe UI", 42, "bold"), text_color="#FFFFFF")
        countdown.pack(pady=(0, 8))
        progress = ctk.CTkProgressBar(panel, width=420)
        progress.pack(pady=(4, 14))
        progress.set(0)
        meter = ctk.CTkFrame(panel, fg_color="transparent", height=72)
        meter.pack(pady=(4, 10))
        meter.pack_propagate(False)
        bars = []
        for _ in range(9):
            bar = ctk.CTkFrame(meter, width=12, height=18, corner_radius=5, fg_color="#374151")
            bar.pack(side="left", padx=4, pady=(46, 0))
            bars.append(bar)
        status = ctk.CTkLabel(panel, text="Press Start Recording when ready.", wraplength=520)
        status.pack(pady=12)
        start_btn = ctk.CTkButton(panel, text="Start Voice Capture", width=230, height=44)
        start_btn.pack(pady=12)
        recording = {"active": False, "start": 0.0, "levels": queue.Queue(), "phase": "ready"}

        def set_meter_idle():
            render_level(0.0)

        def render_level(level: float):
            level = max(0.0, min(level * 28.0, 1.0))
            shape = [0.24, 0.42, 0.68, 0.9, 1.0, 0.9, 0.68, 0.42, 0.24]
            for bar in bars:
                index = bars.index(bar)
                height = int(16 + 48 * level * shape[index])
                color = "#4CC9F0" if level > 0.08 else "#374151"
                bar.configure(height=height, fg_color=color)
                bar.pack_configure(pady=(64 - height, 0))

        def pump_recording(job_id: int):
            if job_id != self.voice_job_id:
                return
            last_level = None
            while not recording["levels"].empty():
                last_level = recording["levels"].get_nowait()
            if last_level is not None:
                render_level(last_level)

            if recording["active"]:
                elapsed = perf_counter() - recording["start"]
                progress.set(min(elapsed / self.auth.voice.seconds, 1.0))
                if elapsed >= self.auth.voice.seconds and recording["phase"] == "recording":
                    recording["phase"] = "processing"
                    phase.configure(text="Processing", text_color="#FDE68A")
                    countdown.configure(text="Checking")
                    status.configure(text="Processing your voiceprint. Keep the app open.")
                self.after(80, lambda: pump_recording(job_id))

        def start_recording():
            self.voice_job_id += 1
            job_id = self.voice_job_id
            start_btn.configure(state="disabled")
            progress.set(0)
            set_meter_idle()
            phase.configure(text="Get Ready", text_color="#A7F3D0")
            status.configure(text="Recording will begin after the countdown.")

            def countdown_step(number: int):
                if job_id != self.voice_job_id:
                    return
                if number > 0:
                    countdown.configure(text=str(number))
                    self.after(850, lambda: countdown_step(number - 1))
                    return

                phase.configure(text="Recording", text_color="#4CC9F0")
                countdown.configure(text="SPEAK NOW")
                status.configure(text=f"Say clearly: {VOICE_PHRASE}")
                recording["active"] = True
                recording["start"] = perf_counter()
                recording["levels"] = queue.Queue()
                recording["phase"] = "recording"
                pump_recording(job_id)
                threading.Thread(target=worker, daemon=True).start()

            def worker():
                result = self.auth.voice.capture_template(
                    phrase=VOICE_PHRASE,
                    level_callback=lambda level: recording["levels"].put(level),
                )

                def finish():
                    if job_id != self.voice_job_id:
                        return
                    recording["active"] = False
                    progress.set(1 if result.ok else 0)
                    if result.ok:
                        phase.configure(text="Complete", text_color="#A7F3D0")
                        countdown.configure(text="Done")
                        status.configure(text=result.message)
                        set_meter_idle()
                        on_success(result.template)
                        return
                    else:
                        phase.configure(text="Try Again", text_color="#FCA5A5")
                        countdown.configure(text="Retry")
                        status.configure(text=result.message)
                        messagebox.showerror("Voice Capture", result.message)
                        start_btn.configure(state="normal")
                        set_meter_idle()

                self.after(0, finish)

            countdown_step(3)

        start_btn.configure(command=start_recording)

    def _login_attempts_left(self, step: str) -> int:
        attempts = self.login_state.setdefault("attempts", {})
        return self._retry_limit() - int(attempts.get(step, 0))

    def _use_login_retry(self, step: str) -> int:
        attempts = self.login_state.setdefault("attempts", {})
        attempts[step] = int(attempts.get(step, 0)) + 1
        return self._retry_limit() - attempts[step]

    def _reset_login_retry(self, step: str) -> None:
        attempts = self.login_state.setdefault("attempts", {})
        attempts[step] = 0

    def show_register(self):
        payload = self.registration_state.get("payload", {})
        _, body = self._wizard_page(
            "Create Account",
            "Enter account details first. Biometric enrollment starts only after this screen is valid.",
            REGISTER_STEPS,
            0,
            self.show_home,
        )
        panel = ctk.CTkFrame(body, corner_radius=12)
        panel.pack(fill="both", expand=True, padx=150, pady=8)
        panel.grid_columnconfigure(0, weight=1)
        panel.grid_columnconfigure(1, weight=1)

        fields = {}
        labels = ["Full Name", "Username", "Email", "Mobile Number", "Password", "Confirm Password"]
        keys = {
            "Full Name": "full_name",
            "Username": "username",
            "Email": "email",
            "Mobile Number": "mobile",
            "Password": "password",
            "Confirm Password": "confirm",
        }
        for index, label in enumerate(labels):
            row = index // 2
            col = index % 2
            cell = ctk.CTkFrame(panel, fg_color="transparent")
            cell.grid(row=row, column=col, sticky="ew", padx=22, pady=12)
            ctk.CTkLabel(cell, text=label, anchor="w").pack(fill="x")
            show = "*" if "Password" in label else ""
            entry = ctk.CTkEntry(cell, height=42, show=show)
            entry.insert(0, payload.get(keys[label], ""))
            entry.pack(fill="x", pady=(6, 0))
            fields[label] = entry

        strength = ctk.CTkLabel(panel, text="Password strength: use 10+ characters with mixed case, number, and symbol.")
        strength.grid(row=3, column=0, columnspan=2, pady=(10, 0))
        consent_var = BooleanVar(value=bool(payload.get("consent")))
        consent = ctk.CTkCheckBox(
            panel,
            variable=consent_var,
            text="I consent to local encrypted storage of my biometric templates, profile photo, and audit logs.",
        )
        consent.grid(row=4, column=0, columnspan=2, sticky="w", padx=22, pady=(12, 4))
        status = ctk.CTkLabel(panel, text="", text_color="#4CC9F0")
        status.grid(row=5, column=0, columnspan=2, pady=(18, 8))

        def update_strength(_event=None):
            score, msg = self.auth.password_strength(fields["Password"].get())
            color = "#2CC36B" if score >= 3 else "#F59E0B" if score == 2 else "#F72585"
            strength.configure(text=f"Password strength: {msg}", text_color=color)

        fields["Password"].bind("<KeyRelease>", update_strength)

        def continue_flow():
            data = {
                "full_name": fields["Full Name"].get().strip(),
                "username": fields["Username"].get().strip(),
                "email": fields["Email"].get().strip(),
                "mobile": fields["Mobile Number"].get().strip(),
                "password": fields["Password"].get(),
                "confirm": fields["Confirm Password"].get(),
                "consent": consent_var.get(),
            }
            ok, msg = self.auth.validate_registration_payload(data)
            if not ok:
                status.configure(text=msg, text_color="#F72585")
                messagebox.showerror("Validation", msg)
                return
            self.registration_state = {"payload": data}
            status.configure(text=msg, text_color="#4CC9F0")
            self.show_register_face()

        continue_btn = ctk.CTkButton(panel, text="Continue to Face ID", height=46, command=continue_flow)
        continue_btn.grid(row=6, column=0, columnspan=2, pady=20)
        for entry in fields.values():
            entry.bind("<Return>", lambda _event: continue_flow())
        update_strength()

    def show_register_face(self):
        self._show_camera_step(
            title="Register Face ID",
            subtitle="Place your face inside the center guide. The app collects several aligned samples and rejects extra faces.",
            steps=REGISTER_STEPS,
            active_index=1,
            required_samples=8,
            processor=self.auth.face.extract_embedding,
            sample_getter=lambda result: result.embedding,
            template_builder=self.auth.face.template_from_samples,
            on_complete=self._finish_register_face,
            back_command=self.show_register,
            process_every=2,
            preview_decorator=self.auth.face.draw_alignment_overlay,
            min_sample_gap=0.28,
        )

    def _finish_register_face(self, template, frame):
        self.registration_state["face"] = template
        self.registration_state["profile_frame"] = frame
        messagebox.showinfo("Face ID", "Face ID enrolled successfully.")
        self.show_register_palm()

    def show_register_palm(self):
        self._show_camera_step(
            title="Register Palm Gesture",
            subtitle="Show exactly one open hand to the camera. MediaPipe tracks the landmarks until registration is stable.",
            steps=REGISTER_STEPS,
            active_index=2,
            required_samples=10,
            processor=self.auth.palm.extract_sample,
            sample_getter=lambda result: result.template,
            template_builder=self.auth.palm.template_from_samples,
            on_complete=self._finish_register_palm,
            back_command=self.show_register_face,
            process_every=3,
        )

    def _finish_register_palm(self, template, _frame):
        self.registration_state["palm"] = template
        messagebox.showinfo("Palm Gesture", "Palm gesture enrolled successfully.")
        self.show_register_voice()

    def show_register_voice(self):
        self._show_voice_step(
            title="Register Voice Phrase",
            subtitle="The final enrollment step records your voiceprint for the fixed phrase.",
            steps=REGISTER_STEPS,
            active_index=3,
            on_success=self._finish_register_voice,
            back_command=self.show_register_palm,
        )

    def _finish_register_voice(self, template):
        self.registration_state["voice"] = template
        ok, msg = self.auth.complete_registration(
            self.registration_state["payload"],
            self.registration_state["face"],
            self.registration_state["palm"],
            self.registration_state["voice"],
            self.registration_state.get("profile_frame"),
        )
        if ok:
            messagebox.showinfo("Registration Complete", msg)
            self.registration_state = {}
            self.show_login()
        else:
            messagebox.showerror("Registration Error", msg)
            self.show_register()

    def show_login(self):
        self.refresh_settings()
        self.login_state = {"attempts": {}}
        factors = [self._factor_name(factor) for factor in self._required_login_factors()]
        factor_text = ", ".join(factors)
        _, body = self._wizard_page(
            "User Login",
            f"Start with username and password. This device is configured to require: {factor_text}.",
            LOGIN_STEPS,
            0,
            self.show_home,
        )
        panel = ctk.CTkFrame(body, corner_radius=12)
        panel.pack(fill="both", expand=True, padx=240, pady=18)
        ctk.CTkLabel(panel, text="Password Check", font=("Segoe UI", 26, "bold")).pack(pady=(54, 24))
        username = ctk.CTkEntry(panel, placeholder_text="Username", width=420, height=42)
        password = ctk.CTkEntry(panel, placeholder_text="Password", width=420, height=42, show="*")
        username.pack(pady=8)
        password.pack(pady=8)
        status = ctk.CTkLabel(panel, text="Enter your username and password.", text_color="#4CC9F0")
        status.pack(pady=16)

        def do_login():
            user, msg = self.auth.authenticate_password(username.get().strip(), password.get())
            status.configure(text=msg, text_color="#4CC9F0" if user else "#F72585")
            if not user:
                left = self._use_login_retry("password")
                if left > 0:
                    messagebox.showwarning("Login", f"{msg}\n\nTry again. Attempts left: {left}")
                    password.delete(0, "end")
                    password.focus_set()
                    return
                messagebox.showerror("Login", "Too many password attempts. Returning to home.")
                self.login_state = {}
                self.show_home()
                return
            self.login_state["user"] = user
            self.login_state["required_factors"] = self._required_login_factors()
            self.login_state["verified_factors"] = set()
            self._reset_login_retry("password")
            if int(user["must_reenroll"] or 0):
                messagebox.showwarning(
                    "Re-enrollment Required",
                    "An admin has required biometric re-enrollment. Complete the biometric setup before dashboard access.",
                )
                self.start_reenroll(user, return_to_dashboard=True)
                return
            self._advance_login_flow()

        ctk.CTkButton(panel, text="Continue", width=240, height=44, command=do_login).pack(pady=10)
        ctk.CTkButton(panel, text="Forgot Password", fg_color="transparent", border_width=1, command=self.show_forgot).pack(
            pady=6
        )
        username.bind("<Return>", lambda _event: do_login())
        password.bind("<Return>", lambda _event: do_login())

    def _advance_login_flow(self):
        required = self.login_state.get("required_factors") or self._required_login_factors()
        verified = self.login_state.setdefault("verified_factors", set())
        for factor in required:
            if factor not in verified:
                if factor == "face":
                    self.show_login_face()
                elif factor == "palm":
                    self.show_login_palm()
                elif factor == "voice":
                    self.show_login_voice()
                return

        user = self.login_state["user"]
        self.auth.record_login_success(user)
        self.current_user = self.db.get_user_by_id(user["id"]) or user
        winsound.MessageBeep(winsound.MB_ICONASTERISK)
        passed = ", ".join(self._factor_name(factor) for factor in required)
        messagebox.showinfo("Access Granted", f"Login complete. Verified factors: {passed}.")
        self.show_dashboard()

    def show_login_face(self):
        self._show_camera_step(
            title="Verify Face ID",
            subtitle="Password verified. Align your face in the guide while the app checks a few stable samples.",
            steps=LOGIN_STEPS,
            active_index=1,
            required_samples=5,
            processor=self.auth.face.extract_embedding,
            sample_getter=lambda result: result.embedding,
            template_builder=self.auth.face.template_from_samples,
            on_complete=self._finish_login_face,
            back_command=self.show_login,
            process_every=2,
            preview_decorator=self.auth.face.draw_alignment_overlay,
            min_sample_gap=0.24,
        )

    def _finish_login_face(self, template, frame):
        user = self.login_state["user"]
        ok, msg = self.auth.verify_face_step(user, template, frame)
        if ok:
            self.login_state.setdefault("verified_factors", set()).add("face")
            self._reset_login_retry("face")
            messagebox.showinfo("Face ID", msg)
            self._advance_login_flow()
            return
        left = self._use_login_retry("face")
        if left > 0:
            messagebox.showwarning("Face ID", f"{msg}\n\nTry Face ID again. Attempts left: {left}")
            self.show_login_face()
            return
        self.auth.record_biometric_failure(user, f"Face verification failed after 3 attempts: {msg}")
        messagebox.showerror("Face ID", "Face ID failed 3 times. Returning to login.")
        self.show_login()

    def show_login_palm(self):
        self._show_camera_step(
            title="Verify Palm Gesture",
            subtitle="Face ID verified. Show the same registered hand; keep every other hand out of frame.",
            steps=LOGIN_STEPS,
            active_index=2,
            required_samples=6,
            processor=self.auth.palm.extract_sample,
            sample_getter=lambda result: result.template,
            template_builder=self.auth.palm.template_from_samples,
            on_complete=self._finish_login_palm,
            back_command=self.show_login_face,
            process_every=3,
        )

    def _finish_login_palm(self, template, _frame):
        user = self.login_state["user"]
        ok, msg = self.auth.verify_palm_step(user, template)
        if ok:
            self.login_state.setdefault("verified_factors", set()).add("palm")
            self._reset_login_retry("palm")
            messagebox.showinfo("Palm Gesture", msg)
            self._advance_login_flow()
            return
        left = self._use_login_retry("palm")
        if left > 0:
            messagebox.showwarning("Palm Gesture", f"{msg}\n\nTry Palm Gesture again. Attempts left: {left}")
            self.show_login_palm()
            return
        self.auth.record_biometric_failure(user, f"Palm verification failed after 3 attempts: {msg}")
        messagebox.showerror("Palm Gesture", "Palm Gesture failed 3 times. Returning to login.")
        self.show_login()

    def show_login_voice(self):
        self._show_voice_step(
            title="Verify Voice Phrase",
            subtitle="Palm gesture verified. Speak the phrase to complete login.",
            steps=LOGIN_STEPS,
            active_index=3,
            on_success=self._finish_login_voice,
            back_command=self.show_login_palm,
        )

    def _finish_login_voice(self, template):
        user = self.login_state["user"]
        ok, msg = self.auth.verify_voice_step(user, template)
        if ok:
            self.login_state.setdefault("verified_factors", set()).add("voice")
            self._reset_login_retry("voice")
            messagebox.showinfo("Voice Phrase", msg)
            self._advance_login_flow()
            return
        left = self._use_login_retry("voice")
        if left > 0:
            messagebox.showwarning("Voice Phrase", f"{msg}\n\nTry Voice Phrase again. Attempts left: {left}")
            self.show_login_voice()
            return
        self.auth.record_biometric_failure(user, f"Voice verification failed after 3 attempts: {msg}")
        messagebox.showerror("Voice Phrase", "Voice Phrase failed 3 times. Returning to login.")
        self.show_login()

    def start_reenroll(self, user=None, return_to_dashboard: bool = True):
        user = user or self.current_user
        if not user:
            self.show_home()
            return
        self.reenroll_state = {"user": user, "return_to_dashboard": return_to_dashboard}
        self.show_reenroll_face()

    def show_reenroll_face(self):
        self._show_camera_step(
            title="Re-enroll Face ID",
            subtitle="Replace the saved face template with fresh samples. This is useful after device, lighting, or appearance changes.",
            steps=REGISTER_STEPS,
            active_index=1,
            required_samples=8,
            processor=self.auth.face.extract_embedding,
            sample_getter=lambda result: result.embedding,
            template_builder=self.auth.face.template_from_samples,
            on_complete=self._finish_reenroll_face,
            back_command=self.show_dashboard if self.current_user else self.show_login,
            process_every=2,
            preview_decorator=self.auth.face.draw_alignment_overlay,
            min_sample_gap=0.28,
        )

    def _finish_reenroll_face(self, template, frame):
        self.reenroll_state["face"] = template
        self.reenroll_state["profile_frame"] = frame
        messagebox.showinfo("Face ID", "New Face ID samples saved for this re-enrollment.")
        self.show_reenroll_palm()

    def show_reenroll_palm(self):
        self._show_camera_step(
            title="Re-enroll Palm Gesture",
            subtitle="Show exactly one open hand. Use the hand you want to use for future logins.",
            steps=REGISTER_STEPS,
            active_index=2,
            required_samples=10,
            processor=self.auth.palm.extract_sample,
            sample_getter=lambda result: result.template,
            template_builder=self.auth.palm.template_from_samples,
            on_complete=self._finish_reenroll_palm,
            back_command=self.show_reenroll_face,
            process_every=3,
        )

    def _finish_reenroll_palm(self, template, _frame):
        self.reenroll_state["palm"] = template
        messagebox.showinfo("Palm Gesture", "New palm template saved for this re-enrollment.")
        self.show_reenroll_voice()

    def show_reenroll_voice(self):
        self._show_voice_step(
            title="Re-enroll Voice Phrase",
            subtitle="Record a fresh voiceprint for the fixed phrase.",
            steps=REGISTER_STEPS,
            active_index=3,
            on_success=self._finish_reenroll_voice,
            back_command=self.show_reenroll_palm,
        )

    def _finish_reenroll_voice(self, template):
        user = self.reenroll_state["user"]
        ok, msg = self.auth.update_user_biometrics(
            user,
            self.reenroll_state["face"],
            self.reenroll_state["palm"],
            template,
            self.reenroll_state.get("profile_frame"),
        )
        if not ok:
            messagebox.showerror("Re-enrollment", msg)
            self.show_dashboard() if self.current_user else self.show_login()
            return
        self.current_user = self.db.get_user_by_id(user["id"])
        self.login_state["user"] = self.current_user
        messagebox.showinfo("Re-enrollment", msg)
        if self.reenroll_state.get("return_to_dashboard", True):
            self.auth.record_login_success(self.current_user)
            self.show_dashboard()
        else:
            self.show_login()

    def show_dashboard(self):
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=0)
        frame.pack(fill="both", expand=True)
        self.current_frame = frame
        user = self.current_user
        ctk.CTkLabel(frame, text=f"Welcome, {user['full_name']}", font=("Segoe UI", 30, "bold")).pack(
            pady=(24, 10)
        )
        last_login = self.db.latest_successful_login(user["id"]) or "First login"
        ctk.CTkLabel(frame, text=f"Last successful login: {last_login}", font=("Segoe UI", 14)).pack()
        failed_rows = [r for r in self.db.get_login_attempts(limit=20, username_filter=user["username"]) if r["success"] == 0]
        last_failed = failed_rows[0]["created_at"] if failed_rows else "No failed login recorded"
        status_bits = [
            "Active" if int(user["is_active"] or 0) else "Deactivated",
            "Re-enrollment required" if int(user["must_reenroll"] or 0) else "Biometrics current",
        ]
        ctk.CTkLabel(frame, text=f"Account status: {' | '.join(status_bits)} | Last failed login: {last_failed}", font=("Segoe UI", 14)).pack()

        actions = ctk.CTkFrame(frame, corner_radius=14)
        actions.pack(fill="x", padx=30, pady=25)
        ctk.CTkButton(actions, text="Profile", command=self.show_profile).pack(side="left", padx=10, pady=14)
        ctk.CTkButton(actions, text="File Vault", command=self.show_file_vault).pack(side="left", padx=10, pady=14)
        ctk.CTkButton(actions, text="Change Password", command=self.change_password).pack(side="left", padx=10, pady=14)
        ctk.CTkButton(actions, text="Re-enroll Biometrics", command=lambda: self.start_reenroll(self.current_user)).pack(side="left", padx=10, pady=14)
        ctk.CTkButton(actions, text="Logout", fg_color="#B5179E", command=self.logout).pack(
            side="right", padx=16, pady=14
        )

        welcome = ctk.CTkFrame(frame, corner_radius=14)
        welcome.pack(fill="both", expand=True, padx=30, pady=(5, 25))
        ctk.CTkLabel(welcome, text="Security overview", font=("Segoe UI", 24, "bold")).pack(pady=(70, 12))
        ctk.CTkLabel(
            welcome,
            text=(
                "Face, palm, and voice templates are stored encrypted locally. "
                "Use re-enrollment if the camera, microphone, appearance, or environment changes."
            ),
            font=("Segoe UI", 15),
            wraplength=720,
            justify="center",
        ).pack(pady=8)
        ctk.CTkButton(welcome, text="Export My Data", command=self.export_my_data).pack(pady=(24, 8))
        ctk.CTkButton(welcome, text="Delete My Account", fg_color="#B5179E", command=self.delete_my_account).pack(pady=8)

    def export_my_data(self):
        if not self.current_user:
            return
        user = self.current_user
        out = filedialog.asksaveasfilename(
            title="Export my account data",
            defaultextension=".json",
            initialfile=f"{user['username']}_account_export.json",
            filetypes=[("JSON files", "*.json")],
        )
        if not out:
            return
        data = {
            "profile": {
                "id": user["id"],
                "full_name": user["full_name"],
                "username": user["username"],
                "email": user["email"],
                "mobile": user["mobile"],
                "created_at": user["created_at"],
                "consent_accepted_at": user["consent_accepted_at"],
            },
            "login_attempts": [dict(row) for row in self.db.get_login_attempts(limit=200, username_filter=user["username"])],
            "activity_logs": [dict(row) for row in self.db.get_activity_logs(limit=200, user_id=user["id"])],
            "vault_files": [dict(row) for row in self.db.get_user_files(user["id"])],
        }
        Path(out).write_text(json.dumps(data, indent=2), encoding="utf-8")
        messagebox.showinfo("Data Export", f"Account data exported:\n{out}")

    def delete_my_account(self):
        if not self.current_user:
            return
        user = self.current_user
        if not messagebox.askyesno(
            "Delete My Account",
            f"Delete '{user['username']}', biometric templates, vault records, profile photo, and local vault files?\n\nThis cannot be undone.",
        ):
            return
        vault_files = self.db.get_user_files(user["id"])
        photo_path = user["profile_photo_path"]
        deleted = self.db.delete_user(user["id"])
        if not deleted:
            messagebox.showerror("Delete My Account", "Account could not be deleted.")
            return
        for file_row in vault_files:
            path = Path(file_row["file_path"])
            if path.exists() and path.is_file():
                path.unlink()
        if photo_path and Path(photo_path).exists():
            Path(photo_path).unlink()
        vault_dir = BASE_DIR / "assets" / "vault" / f"user_{user['id']}"
        if vault_dir.exists():
            shutil.rmtree(vault_dir, ignore_errors=True)
        self.current_user = None
        messagebox.showinfo("Delete My Account", "Account and local files deleted.")
        self.show_home()

    def _vault_dir(self):
        path = BASE_DIR / "assets" / "vault" / f"user_{self.current_user['id']}"
        path.mkdir(parents=True, exist_ok=True)
        return path

    @staticmethod
    def _format_size(size_bytes: int) -> str:
        size = float(size_bytes or 0)
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024 or unit == "GB":
                return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
            size /= 1024
        return f"{size:.1f} GB"

    def show_file_vault(self):
        if not self.current_user:
            self.show_home()
            return
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=0)
        frame.pack(fill="both", expand=True)
        self.current_frame = frame

        top = ctk.CTkFrame(frame, corner_radius=0, height=78)
        top.pack(fill="x")
        top.pack_propagate(False)
        ctk.CTkButton(top, text="Back", width=90, fg_color="transparent", border_width=1, command=self.show_dashboard).pack(
            side="left", padx=20, pady=18
        )
        ctk.CTkLabel(top, text="Private File Vault", font=("Segoe UI", 27, "bold")).pack(side="left", padx=10, pady=18)

        info = ctk.CTkFrame(frame, corner_radius=12)
        info.pack(fill="x", padx=30, pady=(20, 12))
        ctk.CTkLabel(
            info,
            text="Upload images, music, documents, and other files. Vault files are encrypted locally and decrypted only when opened or exported.",
            font=("Segoe UI", 15),
            wraplength=900,
        ).pack(side="left", padx=18, pady=16)
        ctk.CTkButton(info, text="Open Vault Folder", command=lambda: os.startfile(self._vault_dir())).pack(side="right", padx=8, pady=12)
        ctk.CTkButton(info, text="Upload Files", command=lambda: upload_files()).pack(side="right", padx=18, pady=12)

        controls = ctk.CTkFrame(frame, fg_color="transparent")
        controls.pack(fill="x", padx=30, pady=(0, 12))
        search_var = StringVar(value="")
        type_var = StringVar(value="All")
        search = ctk.CTkEntry(controls, placeholder_text="Search vault files", textvariable=search_var, width=260)
        search.pack(side="left", padx=(0, 8))
        ctk.CTkOptionMenu(controls, variable=type_var, values=["All", "Images", "Documents", "Audio", "Other"], command=lambda _v: refresh()).pack(
            side="left", padx=8
        )
        storage_label = ctk.CTkLabel(controls, text="")
        storage_label.pack(side="right", padx=8)

        list_frame = ctk.CTkScrollableFrame(frame, corner_radius=12)
        list_frame.pack(fill="both", expand=True, padx=30, pady=(0, 26))

        def decrypt_row_to(row, destination: Path):
            source = Path(row["file_path"])
            if not source.exists():
                messagebox.showerror("File Vault", "This encrypted vault file is missing from disk.")
                return False
            try:
                if int(row["encrypted"] or 0):
                    decrypt_file(source, destination)
                else:
                    shutil.copy2(source, destination)
                return True
            except Exception as exc:
                messagebox.showerror("File Vault", f"Could not decrypt file: {exc}")
                return False

        def open_file(file_id: int):
            row = self.db.get_user_file(self.current_user["id"], file_id)
            if not row:
                messagebox.showerror("File Vault", "File record not found.")
                return
            temp_dir = Path(tempfile.gettempdir()) / "mfa_vault_preview" / f"user_{self.current_user['id']}"
            temp_path = temp_dir / row["original_name"]
            if decrypt_row_to(row, temp_path):
                os.startfile(temp_path)

        def export_file(file_id: int):
            row = self.db.get_user_file(self.current_user["id"], file_id)
            if not row:
                messagebox.showerror("File Vault", "File record not found.")
                return
            out = filedialog.asksaveasfilename(
                title="Export decrypted copy",
                initialfile=row["original_name"],
            )
            if not out:
                return
            if decrypt_row_to(row, Path(out)):
                self.db.add_activity(self.current_user["id"], "FILE_EXPORT", f"Exported {row['original_name']}")
                messagebox.showinfo("File Vault", f"Decrypted copy exported:\n{out}")

        def file_matches_filter(row) -> bool:
            query = search_var.get().strip().lower()
            if query and query not in row["original_name"].lower():
                return False
            mime = (row["mime_type"] or "").lower()
            selected = type_var.get()
            if selected == "Images":
                return mime.startswith("image/")
            if selected == "Audio":
                return mime.startswith("audio/")
            if selected == "Documents":
                return any(part in mime for part in ("pdf", "word", "text", "spreadsheet", "presentation", "document"))
            if selected == "Other":
                return not (mime.startswith("image/") or mime.startswith("audio/") or any(part in mime for part in ("pdf", "word", "text", "spreadsheet", "presentation", "document")))
            return True

        def delete_file(file_id: int):
            row = self.db.get_user_file(self.current_user["id"], file_id)
            if not row:
                messagebox.showerror("File Vault", "File record not found.")
                return
            if not messagebox.askyesno(
                "Delete File",
                f"Delete '{row['original_name']}' from the encrypted vault?\n\nThis cannot be undone.",
            ):
                return
            deleted = self.db.delete_user_file(self.current_user["id"], file_id)
            if deleted and Path(deleted["file_path"]).exists():
                Path(deleted["file_path"]).unlink()
            self.db.add_activity(self.current_user["id"], "FILE_DELETE", f"Deleted {row['original_name']}")
            refresh()

        def refresh():
            for child in list_frame.winfo_children():
                child.destroy()
            rows = self.db.get_user_files(self.current_user["id"])
            total_size = sum(int(row["size_bytes"] or 0) for row in rows)
            storage_label.configure(text=f"{len(rows)} file(s) | {self._format_size(total_size)} stored")
            rows = [row for row in rows if file_matches_filter(row)]
            if not rows:
                ctk.CTkLabel(list_frame, text="No files uploaded yet.", font=("Segoe UI", 16)).pack(pady=30)
                return
            for row in rows:
                item = ctk.CTkFrame(list_frame, corner_radius=8)
                item.pack(fill="x", padx=10, pady=8)
                protected = "encrypted" if int(row["encrypted"] or 0) else "legacy"
                meta = f"{row['mime_type'] or 'file'} | {self._format_size(row['size_bytes'])} | {protected} | {row['created_at']}"
                ctk.CTkLabel(item, text=row["original_name"], anchor="w", font=("Segoe UI", 15, "bold")).pack(
                    side="left", padx=(14, 10), pady=12
                )
                ctk.CTkLabel(item, text=meta, anchor="w", text_color="#C7D2FE").pack(side="left", padx=8)
                ctk.CTkButton(item, text="Open", width=82, command=lambda fid=row["id"]: open_file(fid)).pack(
                    side="right", padx=8, pady=10
                )
                ctk.CTkButton(item, text="Export", width=82, command=lambda fid=row["id"]: export_file(fid)).pack(
                    side="right", padx=8, pady=10
                )
                ctk.CTkButton(
                    item,
                    text="Delete",
                    width=82,
                    fg_color="#B5179E",
                    command=lambda fid=row["id"]: delete_file(fid),
                ).pack(side="right", padx=8, pady=10)

        def upload_files():
            paths = filedialog.askopenfilenames(title="Choose files to save in your vault")
            if not paths:
                return
            vault_dir = self._vault_dir()
            saved = 0
            for raw_path in paths:
                source = Path(raw_path)
                if not source.is_file():
                    continue
                stored_name = f"{uuid.uuid4().hex}{source.suffix.lower()}"
                destination = vault_dir / f"{stored_name}.vault"
                encrypt_file(source, destination)
                mime_type = mimetypes.guess_type(source.name)[0] or "application/octet-stream"
                self.db.add_user_file(
                    self.current_user["id"],
                    source.name,
                    destination.name,
                    str(destination),
                    mime_type,
                    source.stat().st_size,
                    encrypted=True,
                )
                saved += 1
            if saved:
                self.db.add_activity(self.current_user["id"], "FILE_UPLOAD", f"Uploaded {saved} vault file(s).")
                messagebox.showinfo("File Vault", f"{saved} file(s) uploaded.")
            refresh()

        search.bind("<KeyRelease>", lambda _event: refresh())
        refresh()

    def make_report(self):
        rows = [dict(x) for x in self.db.get_login_attempts(limit=200)]
        path = generate_login_report(rows)
        messagebox.showinfo("Report", f"PDF report generated:\n{path}")

    def attendance_mode(self):
        if not self.current_user:
            return
        self.db.add_activity(self.current_user["id"], "ATTENDANCE", "Attendance marked via dashboard action.")
        messagebox.showinfo("Attendance", "Attendance marked successfully.")

    def show_profile(self):
        self.clear_frame()
        frame = ctk.CTkFrame(self)
        frame.pack(fill="both", expand=True, padx=80, pady=60)
        self.current_frame = frame
        u = self.current_user
        ctk.CTkLabel(frame, text="Profile", font=("Segoe UI", 28, "bold")).pack(pady=15)
        info = f"Name: {u['full_name']}\nUsername: {u['username']}\nEmail: {u['email']}\nMobile: {u['mobile']}"
        ctk.CTkLabel(frame, text=info, justify="left", font=("Consolas", 14)).pack(pady=20)
        ctk.CTkButton(frame, text="Back to Dashboard", command=self.show_dashboard).pack(pady=15)

    def show_admin_login(self):
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=16)
        frame.pack(fill="both", expand=True, padx=200, pady=120)
        self.current_frame = frame
        setup = self.admin.setup_required()
        ctk.CTkLabel(frame, text="First Admin Setup" if setup else "Admin Login", font=("Segoe UI", 28, "bold")).pack(pady=26)
        if setup:
            ctk.CTkLabel(
                frame,
                text="Create the first admin account. The old hardcoded admin password is no longer used.",
                wraplength=520,
            ).pack(pady=(0, 12))
        user = ctk.CTkEntry(frame, placeholder_text="Admin username", width=360)
        pwd = ctk.CTkEntry(frame, placeholder_text="Admin password", width=360, show="*")
        user.pack(pady=8)
        pwd.pack(pady=8)
        confirm = None
        if setup:
            confirm = ctk.CTkEntry(frame, placeholder_text="Confirm admin password", width=360, show="*")
            confirm.pack(pady=8)

        def do_admin():
            if setup:
                if confirm and pwd.get() != confirm.get():
                    messagebox.showerror("Admin Setup", "Admin passwords do not match.")
                    return
                ok, msg = self.admin.create_admin(user.get(), pwd.get())
                if not ok:
                    messagebox.showerror("Admin Setup", msg)
                    return
                messagebox.showinfo("Admin Setup", msg)
                self.show_admin_panel()
                return
            if self.admin.login(user.get().strip(), pwd.get()):
                self.show_admin_panel()
            else:
                messagebox.showerror("Admin", "Invalid admin credentials.")

        ctk.CTkButton(frame, text="Create Admin" if setup else "Enter Admin Panel", command=do_admin, width=220).pack(pady=20)
        ctk.CTkButton(frame, text="Back", fg_color="transparent", border_width=1, command=self.show_home).pack()
        user.bind("<Return>", lambda _event: do_admin())
        pwd.bind("<Return>", lambda _event: do_admin())
        if confirm:
            confirm.bind("<Return>", lambda _event: do_admin())

    def show_admin_panel(self):
        self.admin_session = True
        self.clear_frame()
        frame = ctk.CTkFrame(self)
        frame.pack(fill="both", expand=True)
        self.current_frame = frame
        ctk.CTkLabel(frame, text="Admin Panel", font=("Segoe UI", 30, "bold")).pack(pady=(20, 10))

        top = ctk.CTkFrame(frame)
        top.pack(fill="x", padx=20, pady=10)
        search = ctk.CTkEntry(top, placeholder_text="Search username")
        search.pack(side="left", padx=8, pady=8)
        delete_id = ctk.CTkEntry(top, placeholder_text="User ID", width=110)
        delete_id.pack(side="left", padx=8, pady=8)
        reset_password = ctk.CTkEntry(top, placeholder_text="New password", width=170, show="*")
        reset_password.pack(side="left", padx=8, pady=8)

        actions_bar = ctk.CTkFrame(frame)
        actions_bar.pack(fill="x", padx=20, pady=(0, 10))
        actions_bar2 = ctk.CTkFrame(frame)
        actions_bar2.pack(fill="x", padx=20, pady=(0, 10))

        table = ctk.CTkTextbox(frame)
        table.pack(fill="both", expand=True, padx=20, pady=12)

        def refresh():
            key = search.get().strip().lower()
            table.configure(state="normal")
            table.delete("1.0", "end")
            table.insert("1.0", "ID | Status | Re-enroll | Full Name | Username | Email | Mobile | Created At\n" + "-" * 125 + "\n")
            users = self.db.get_all_users()
            for row in users:
                if key and key not in row["username"].lower():
                    continue
                status = "active" if int(row["is_active"] or 0) else "inactive"
                reenroll = "yes" if int(row["must_reenroll"] or 0) else "no"
                line = f"{row['id']} | {status} | {reenroll} | {row['full_name']} | {row['username']} | {row['email']} | {row['mobile']} | {row['created_at']}\n"
                table.insert("end", line)
            table.configure(state="disabled")

        def export_db():
            path = BASE_DIR / "reports" / f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
            result = self.admin.export_database(path)
            messagebox.showinfo("Backup", f"Database exported: {result}")

        def show_attempts():
            rows = self.db.get_login_attempts(limit=50)
            wins = ctk.CTkToplevel(self)
            wins.geometry("900x500")
            wins.title("Failed/Success Login Attempts")
            txt = ctk.CTkTextbox(wins)
            txt.pack(fill="both", expand=True, padx=10, pady=10)
            txt.insert("1.0", "Recent Attempts\n" + "-" * 80 + "\n")
            for r in rows:
                txt.insert("end", f"{r['created_at']} | {r['username']} | {r['success']} | {r['reason']}\n")
            txt.configure(state="disabled")

        def show_stats():
            rows = self.db.get_login_attempts(limit=500)
            total = len(rows)
            failed = len([r for r in rows if r["success"] == 0])
            suspicious = len([r for r in rows if r["success"] == 0 and "verification failed" in (r["reason"] or "").lower()])
            messagebox.showinfo(
                "System Statistics",
                f"Total attempts: {total}\nFailed attempts: {failed}\nAI suspicious activity score: {suspicious}",
            )

        def selected_user():
            raw_id = delete_id.get().strip()
            if not raw_id.isdigit():
                messagebox.showerror("Admin", "Enter the numeric user ID shown in the table.")
                return None
            user_id = int(raw_id)
            user = self.db.get_user_by_id(user_id)
            if not user:
                messagebox.showerror("Admin", "No user found with that ID.")
                return None
            return user

        def unlock_selected_user():
            user = selected_user()
            if not user:
                return
            self.db.unlock_user(user["id"])
            messagebox.showinfo("Unlock User", f"User '{user['username']}' unlocked.")
            refresh()

        def reset_selected_password():
            user = selected_user()
            if not user:
                return
            new_password = reset_password.get()
            score, msg = self.auth.password_strength(new_password)
            if score < 3:
                messagebox.showerror("Reset Password", f"Password is not strong enough. {msg}")
                return
            self.db.change_password(user["id"], new_password)
            self.db.add_activity(user["id"], "ADMIN_PASSWORD_RESET", "Password reset by admin.")
            reset_password.delete(0, "end")
            messagebox.showinfo("Reset Password", f"Password reset for '{user['username']}'.")

        def force_reenroll_selected():
            user = selected_user()
            if not user:
                return
            self.db.set_reenroll_required(user["id"], True)
            messagebox.showinfo("Force Re-enroll", f"'{user['username']}' must re-enroll biometrics on next login.")
            refresh()

        def toggle_selected_active():
            user = selected_user()
            if not user:
                return
            active = not bool(int(user["is_active"] or 0))
            self.db.set_user_active(user["id"], active)
            messagebox.showinfo("Account Status", f"'{user['username']}' is now {'active' if active else 'inactive'}.")
            refresh()

        def show_activity_logs():
            raw_id = delete_id.get().strip()
            user = selected_user() if raw_id else None
            if raw_id and not user:
                return
            rows = self.db.get_activity_logs(limit=100, user_id=user["id"] if user else None)
            wins = ctk.CTkToplevel(self)
            wins.geometry("950x520")
            wins.title("Activity Logs")
            txt = ctk.CTkTextbox(wins)
            txt.pack(fill="both", expand=True, padx=10, pady=10)
            txt.insert("1.0", "Activity Logs\n" + "-" * 90 + "\n")
            for r in rows:
                txt.insert("end", f"{r['created_at']} | user_id={r['user_id']} | {r['action']} | {r['details']}\n")
            txt.configure(state="disabled")

        def delete_selected_user():
            user = selected_user()
            if not user:
                return
            user_id = int(user["id"])
            confirm = messagebox.askyesno(
                "Delete User",
                f"Delete user '{user['username']}' and their saved vault files?\n\nThis cannot be undone.",
            )
            if not confirm:
                return

            vault_files = self.db.get_user_files(user_id)
            photo_path = user["profile_photo_path"]
            deleted = self.db.delete_user(user_id)
            if not deleted:
                messagebox.showerror("Delete User", "User could not be deleted.")
                return

            for file_row in vault_files:
                path = Path(file_row["file_path"])
                if path.exists() and path.is_file():
                    path.unlink()
            if photo_path and Path(photo_path).exists():
                Path(photo_path).unlink()
            vault_dir = BASE_DIR / "assets" / "vault" / f"user_{user_id}"
            if vault_dir.exists():
                shutil.rmtree(vault_dir, ignore_errors=True)

            delete_id.delete(0, "end")
            messagebox.showinfo("Delete User", f"User '{user['username']}' deleted.")
            refresh()

        ctk.CTkButton(actions_bar, text="Search", command=refresh).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar, text="Unlock", command=unlock_selected_user).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar, text="Reset Password", command=reset_selected_password).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar, text="Force Re-enroll", command=force_reenroll_selected).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar, text="Activate/Deactivate", command=toggle_selected_active).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar, text="Delete User", fg_color="#B5179E", command=delete_selected_user).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar2, text="View Login Attempts", command=show_attempts).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar2, text="Activity Logs", command=show_activity_logs).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar2, text="Login Report PDF", command=self.make_report).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar2, text="System Stats", command=show_stats).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar2, text="Export DB", command=export_db).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar2, text="App Settings", command=self.show_settings).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(actions_bar2, text="Back Home", command=self.show_home).pack(side="right", padx=5, pady=8)
        refresh()

    def show_forgot(self):
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=16)
        frame.pack(fill="both", expand=True, padx=200, pady=120)
        self.current_frame = frame
        ctk.CTkLabel(frame, text="Forgot Password", font=("Segoe UI", 28, "bold")).pack(pady=20)
        ctk.CTkLabel(
            frame,
            text=(
                "Ask an admin to unlock your account, reset your password, "
                "or require biometric re-enrollment."
            ),
            wraplength=620,
        ).pack(pady=12)
        ctk.CTkButton(frame, text="Back", command=self.show_login).pack(pady=10)

    def show_settings(self):
        if not self.admin_session:
            messagebox.showerror("Admin Required", "Only an admin can change app settings.")
            self.show_home()
            return
        self.refresh_settings()
        self.clear_frame()
        frame = ctk.CTkFrame(self, corner_radius=0)
        frame.pack(fill="both", expand=True, padx=80, pady=50)
        self.current_frame = frame
        ctk.CTkLabel(frame, text="Admin Security Settings", font=("Segoe UI", 30, "bold")).pack(pady=20)

        form = ctk.CTkFrame(frame, corner_radius=12)
        form.pack(fill="x", padx=30, pady=10)
        form.grid_columnconfigure(1, weight=1)

        def row(label: str, widget, index: int):
            ctk.CTkLabel(form, text=label, anchor="w").grid(row=index, column=0, sticky="w", padx=18, pady=10)
            widget.grid(row=index, column=1, sticky="ew", padx=18, pady=10)

        policy_labels = {
            "Password + Face": "password_plus_face",
            "Password + Face + Palm": "password_plus_face_palm",
            "Password + All Biometrics": "all_factors",
        }
        reverse_policy = {value: label for label, value in policy_labels.items()}
        policy_var = StringVar(value=reverse_policy.get(self.settings.get("login_policy", "password_plus_face"), "Password + Face"))

        session_entry = ctk.CTkEntry(form)
        session_entry.insert(0, self.settings.get("session_timeout_seconds", "600"))
        lockout_entry = ctk.CTkEntry(form)
        lockout_entry.insert(0, self.settings.get("lockout_minutes", "5"))
        retry_entry = ctk.CTkEntry(form)
        retry_entry.insert(0, self.settings.get("retry_count", "3"))
        face_entry = ctk.CTkEntry(form)
        face_entry.insert(0, self.settings.get("face_tolerance", "0.72"))
        palm_entry = ctk.CTkEntry(form)
        palm_entry.insert(0, self.settings.get("palm_threshold", "0.16"))
        voice_entry = ctk.CTkEntry(form)
        voice_entry.insert(0, self.settings.get("voice_threshold", "35.0"))

        row("Normal login policy", ctk.CTkOptionMenu(form, variable=policy_var, values=list(policy_labels.keys())), 0)
        row("Session timeout seconds", session_entry, 1)
        row("Lockout minutes", lockout_entry, 2)
        row("Retry count", retry_entry, 3)
        row("Face tolerance", face_entry, 4)
        row("Palm threshold", palm_entry, 5)
        row("Voice threshold", voice_entry, 6)

        status = ctk.CTkLabel(frame, text="", text_color="#4CC9F0")
        status.pack(pady=8)

        def save_settings():
            try:
                values = {
                    "login_policy": policy_labels[policy_var.get()],
                    "session_timeout_seconds": str(max(60, int(session_entry.get()))),
                    "lockout_minutes": str(max(1, int(lockout_entry.get()))),
                    "retry_count": str(max(1, int(retry_entry.get()))),
                    "face_tolerance": str(float(face_entry.get())),
                    "palm_threshold": str(float(palm_entry.get())),
                    "voice_threshold": str(float(voice_entry.get())),
                }
            except (KeyError, ValueError):
                messagebox.showerror("Settings", "Check numeric settings and selected options.")
                return
            self.db.set_settings(values)
            self.refresh_settings()
            status.configure(text="Settings saved.")
            messagebox.showinfo("Settings", "Admin security settings saved.")

        button_row = ctk.CTkFrame(frame, fg_color="transparent")
        button_row.pack(pady=16)
        ctk.CTkButton(button_row, text="Save Settings", command=save_settings).pack(side="left", padx=8)
        ctk.CTkButton(button_row, text="Run Device Pre-check", command=lambda: self.show_precheck("login")).pack(side="left", padx=8)
        ctk.CTkButton(button_row, text="Back", fg_color="transparent", border_width=1, command=self.show_admin_panel).pack(side="left", padx=8)

    def change_password(self):
        if not self.current_user:
            return
        win = ctk.CTkToplevel(self)
        win.geometry("420x360")
        win.title("Change Password")
        ctk.CTkLabel(win, text="Change Password", font=("Segoe UI", 20, "bold")).pack(pady=15)
        current = ctk.CTkEntry(win, show="*", placeholder_text="Current Password", width=300)
        p1 = ctk.CTkEntry(win, show="*", placeholder_text="New Password", width=300)
        p2 = ctk.CTkEntry(win, show="*", placeholder_text="Confirm Password", width=300)
        current.pack(pady=8)
        p1.pack(pady=8)
        p2.pack(pady=8)
        strength = ctk.CTkLabel(win, text="Use 10+ characters with mixed case, number, and symbol.", wraplength=340)
        strength.pack(pady=(4, 0))

        def update_strength(_event=None):
            score, msg = self.auth.password_strength(p1.get())
            color = "#2CC36B" if score >= 3 else "#F59E0B" if score == 2 else "#F72585"
            strength.configure(text=msg, text_color=color)

        def save():
            a, b = p1.get(), p2.get()
            if not self.db.verify_password(self.current_user, current.get()):
                messagebox.showerror("Password", "Current password is incorrect.")
                return
            score, msg = self.auth.password_strength(a)
            if score < 3:
                messagebox.showerror("Password", f"Password is not strong enough. {msg}")
                return
            if a != b:
                messagebox.showerror("Password", "Passwords do not match.")
                return
            self.db.change_password(self.current_user["id"], a)
            self.db.add_activity(self.current_user["id"], "PASSWORD_CHANGE", "User changed password.")
            messagebox.showinfo("Password", "Password updated successfully.")
            win.destroy()

        ctk.CTkButton(win, text="Update", command=save).pack(pady=14)
        p1.bind("<KeyRelease>", update_strength)
        current.bind("<Return>", lambda _event: save())
        p1.bind("<Return>", lambda _event: save())
        p2.bind("<Return>", lambda _event: save())

    def logout(self):
        if self.current_user:
            self.db.add_activity(self.current_user["id"], "LOGOUT", "User logout")
        self.current_user = None
        self.show_home()

    def on_close(self):
        self.stop_camera()
        self.destroy()


def run():
    app = App()
    app.mainloop()
