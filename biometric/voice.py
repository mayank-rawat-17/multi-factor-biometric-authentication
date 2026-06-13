from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple

import numpy as np

try:
    import librosa
    import sounddevice as sd
    import soundfile as sf
except Exception:  # pragma: no cover
    librosa = None
    sd = None
    sf = None


@dataclass
class VoiceResult:
    ok: bool
    template: Dict
    message: str


VOICE_PHRASE = "My voice is my password"


class VoiceAuthenticator:
    def __init__(self, sample_rate: int = 16000, seconds: int = 4, device_index: Optional[int] = None):
        self.sample_rate = sample_rate
        self.seconds = seconds
        self.device_index = device_index

    @staticmethod
    def input_devices() -> list[tuple[str, str]]:
        if sd is None:
            return []
        devices = []
        try:
            for index, device in enumerate(sd.query_devices()):
                if int(device.get("max_input_channels", 0)) > 0:
                    devices.append((str(index), f"{index}: {device.get('name', 'Microphone')}"))
        except Exception:
            return []
        return devices

    def microphone_available(self) -> tuple[bool, str]:
        if sd is None:
            return False, "sounddevice is not available."
        try:
            device = sd.query_devices(self.device_index, "input")
            name = device.get("name", "default microphone")
            return True, f"Microphone ready: {name}"
        except Exception as exc:
            return False, f"Microphone unavailable: {exc}"

    def sample_level(self, seconds: float = 0.45) -> tuple[bool, float, str]:
        ok, message = self.microphone_available()
        if not ok:
            return False, 0.0, message
        try:
            audio = sd.rec(
                int(seconds * self.sample_rate),
                samplerate=self.sample_rate,
                channels=1,
                dtype="float32",
                device=self.device_index,
            )
            sd.wait()
            rms = float(np.sqrt(np.mean(audio.flatten() ** 2)))
            if rms < 0.001:
                return True, rms, "Microphone works, but the room is very quiet. Speak clearly during voice capture."
            if rms > 0.08:
                return True, rms, "Microphone works, but background noise is high."
            return True, rms, "Microphone level looks usable."
        except Exception as exc:
            return False, 0.0, f"Microphone test failed: {exc}"

    def _record(self, level_callback: Optional[Callable[[float], None]] = None) -> np.ndarray:
        if level_callback is None:
            audio = sd.rec(
                int(self.seconds * self.sample_rate),
                samplerate=self.sample_rate,
                channels=1,
                dtype="float32",
                device=self.device_index,
            )
            sd.wait()
            return audio.flatten()

        chunks = []

        def callback(indata, _frames, _time_info, _status):
            chunk = indata[:, 0].copy()
            chunks.append(chunk)
            rms = float(np.sqrt(np.mean(chunk**2)))
            level_callback(rms)

        blocksize = max(int(self.sample_rate * 0.08), 512)
        with sd.InputStream(
            samplerate=self.sample_rate,
            channels=1,
            dtype="float32",
            blocksize=blocksize,
            device=self.device_index,
            callback=callback,
        ):
            sd.sleep(int(self.seconds * 1000))

        if not chunks:
            return np.array([], dtype=np.float32)
        return np.concatenate(chunks).astype("float32")

    def _to_mfcc(self, y: np.ndarray) -> np.ndarray:
        return np.mean(librosa.feature.mfcc(y=y, sr=self.sample_rate, n_mfcc=20), axis=1)

    def capture_template(
        self,
        phrase: str = VOICE_PHRASE,
        level_callback: Optional[Callable[[float], None]] = None,
    ) -> VoiceResult:
        if librosa is None or sd is None:
            return VoiceResult(False, {}, "Voice dependencies unavailable (install librosa/sounddevice/soundfile).")
        try:
            y = self._record(level_callback=level_callback)
        except Exception as exc:
            return VoiceResult(False, {}, f"Microphone capture failed: {exc}")
        if y.size == 0:
            return VoiceResult(False, {}, "No audio was recorded. Check microphone permission.")
        rms = float(np.sqrt(np.mean(y**2)))
        if rms < 0.004:
            return VoiceResult(False, {}, "Voice was too quiet. Move closer and speak after the countdown.")
        mfcc = self._to_mfcc(y).tolist()
        # Replay protection heuristic: overly flat spectrum often indicates playback.
        zcr = float(np.mean(librosa.feature.zero_crossing_rate(y=y)))
        return VoiceResult(True, {"mfcc": mfcc, "zcr": zcr, "phrase": phrase, "rms": rms}, "Voice registered successfully.")

    @staticmethod
    def compare_templates(stored_template: Dict, current_template: Dict, threshold: float = 35.0) -> Tuple[bool, str]:
        stored = stored_template.get("mfcc")
        if not stored:
            return False, "Stored voice template missing."
        current = current_template.get("mfcc")
        if not current:
            return False, "Current voice sample missing."
        dist = np.linalg.norm(np.array(stored) - np.array(current))
        replay_guard = current_template.get("zcr", 0) > 0.02
        if dist < threshold and replay_guard:
            return True, f"Voice verified (distance={dist:.2f})"
        if not replay_guard:
            return False, "Voice replay suspected (zcr guard)."
        return False, f"Voice mismatch (distance={dist:.2f}). Move closer, reduce background noise, and speak the exact phrase clearly."

    def verify(self, stored_template: Dict, phrase: str = VOICE_PHRASE) -> Tuple[bool, str]:
        cur = self.capture_template(phrase=phrase)
        if not cur.ok:
            return False, cur.message
        return self.compare_templates(stored_template, cur.template)

    @staticmethod
    def to_wav_bytes(samples: np.ndarray, sample_rate: int = 16000) -> bytes:
        if sf is None:
            return b""
        buff = io.BytesIO()
        sf.write(buff, samples, sample_rate, format="WAV")
        return buff.getvalue()
