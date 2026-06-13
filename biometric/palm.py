from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

import cv2
import numpy as np

try:
    import mediapipe as mp
    from mediapipe.tasks import python as mp_python
    from mediapipe.tasks.python import vision as mp_vision
except Exception:  # pragma: no cover
    mp = None
    mp_python = None
    mp_vision = None


BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_HAND_MODEL = BASE_DIR / "assets" / "models" / "hand_landmarker.task"


@dataclass
class PalmResult:
    ok: bool
    template: Dict
    message: str


class PalmAuthenticator:
    def __init__(self, camera_index: int = 0, model_path: Optional[Path] = None):
        self.camera_index = camera_index
        self.model_path = Path(model_path or DEFAULT_HAND_MODEL)
        self.landmarker = None
        self.unavailable_reason = ""

        if mp is None or mp_python is None or mp_vision is None:
            self.unavailable_reason = "MediaPipe is not installed."
            return
        if not self.model_path.exists():
            self.unavailable_reason = f"MediaPipe hand model missing: {self.model_path}"
            return

        try:
            options = mp_vision.HandLandmarkerOptions(
                base_options=mp_python.BaseOptions(model_asset_path=str(self.model_path)),
                running_mode=mp_vision.RunningMode.IMAGE,
                num_hands=2,
                min_hand_detection_confidence=0.74,
                min_hand_presence_confidence=0.74,
                min_tracking_confidence=0.74,
            )
            self.landmarker = mp_vision.HandLandmarker.create_from_options(options)
        except Exception as exc:
            self.unavailable_reason = f"MediaPipe hand tracker failed to start: {exc}"

    def is_available(self) -> bool:
        return self.landmarker is not None

    @staticmethod
    def _signature(landmarks) -> np.ndarray:
        pts = np.array([(lm.x, lm.y, lm.z) for lm in landmarks], dtype=np.float32)
        pts = pts - pts[0]
        scale = float(np.linalg.norm(pts[9])) or float(np.max(np.linalg.norm(pts, axis=1))) or 1.0
        normalized = pts / scale
        wrist_distances = np.linalg.norm(normalized, axis=1)
        fingertip_ids = [4, 8, 12, 16, 20]
        fingertip_distances = []
        for i, first_id in enumerate(fingertip_ids):
            for second_id in fingertip_ids[i + 1 :]:
                fingertip_distances.append(np.linalg.norm(normalized[first_id] - normalized[second_id]))
        return np.concatenate([normalized.flatten(), wrist_distances, np.array(fingertip_distances, dtype=np.float32)])

    @staticmethod
    def _handedness(result, index: int) -> Tuple[str, float]:
        try:
            category = result.handedness[index][0]
            return category.category_name or "Unknown", float(category.score or 0)
        except Exception:
            return "Unknown", 0.0

    def extract_sample(self, frame) -> PalmResult:
        if self.landmarker is None:
            return PalmResult(False, {}, self.unavailable_reason or "MediaPipe hand tracker is not available.")

        rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        image = mp.Image(image_format=mp.ImageFormat.SRGB, data=rgb)
        result = self.landmarker.detect(image)
        hand_count = len(result.hand_landmarks or [])

        if hand_count == 0:
            return PalmResult(False, {}, "No hand detected. Show one open palm clearly in the camera.")
        if hand_count > 1:
            return PalmResult(False, {}, "More than one hand detected. Keep only one hand in the frame.")

        handedness, confidence = self._handedness(result, 0)
        if confidence < 0.65:
            return PalmResult(False, {}, "Hand is visible, but confidence is low. Hold one open palm steady.")

        embedding = self._signature(result.hand_landmarks[0]).tolist()
        return PalmResult(
            True,
            {
                "embedding": embedding,
                "handedness": handedness,
                "confidence": confidence,
                "method": "mediapipe_hand_landmarker_v1",
            },
            f"One {handedness.lower()} hand sample captured.",
        )

    @staticmethod
    def template_from_samples(samples: list) -> Dict:
        embeddings = []
        handedness_votes = {}
        confidences = []
        for sample in samples:
            if isinstance(sample, dict):
                embeddings.append(sample["embedding"])
                handedness = sample.get("handedness", "Unknown")
                handedness_votes[handedness] = handedness_votes.get(handedness, 0) + 1
                confidences.append(float(sample.get("confidence", 0)))
            else:
                embeddings.append(sample)

        handedness = max(handedness_votes, key=handedness_votes.get) if handedness_votes else "Unknown"
        return {
            "embedding": np.mean(np.array(embeddings), axis=0).tolist(),
            "handedness": handedness,
            "confidence": float(np.mean(confidences)) if confidences else 0,
            "method": "mediapipe_hand_landmarker_v1",
            "sample_count": len(samples),
        }

    @staticmethod
    def compare_templates(stored_template: Dict, current_template: Dict, threshold: float = 0.16) -> Tuple[bool, str]:
        embed = stored_template.get("embedding")
        current = current_template.get("embedding")
        if not embed:
            return False, "Stored palm template missing."
        if not current:
            return False, "Current palm sample missing."
        if len(embed) != len(current):
            return False, "Palm template version changed. Please register this user again with MediaPipe palm tracking."

        stored_hand = stored_template.get("handedness")
        current_hand = current_template.get("handedness")
        if stored_hand and current_hand and stored_hand != "Unknown" and current_hand != "Unknown" and stored_hand != current_hand:
            return False, f"Use the same hand registered earlier ({stored_hand})."

        diff = np.array(embed) - np.array(current)
        dist = float(np.linalg.norm(diff) / np.sqrt(max(len(embed), 1)))
        if dist < threshold:
            return True, f"Palm verified (score={dist:.4f})"
        return False, f"Palm mismatch (score={dist:.4f}). Open the same hand fully, keep fingers visible, and hold it steady."

    def capture_template(self, required_samples: int = 10) -> PalmResult:
        if self.landmarker is None:
            return PalmResult(False, {}, self.unavailable_reason or "MediaPipe hand tracker is not available.")

        cap = cv2.VideoCapture(self.camera_index)
        if not cap.isOpened():
            return PalmResult(False, {}, "Cannot open webcam.")
        samples = []
        while len(samples) < required_samples:
            ok, frame = cap.read()
            if not ok:
                break
            result = self.extract_sample(frame)
            if result.ok:
                samples.append(result.template)
        cap.release()

        if len(samples) < required_samples:
            return PalmResult(False, {}, "Palm not detected enough times. Keep one open hand visible.")

        return PalmResult(True, self.template_from_samples(samples), "Palm captured successfully.")

    def verify(self, stored_template: Dict, threshold: float = 0.16) -> Tuple[bool, str]:
        embed = stored_template.get("embedding")
        if not embed:
            return False, "Stored palm template missing."
        cur = self.capture_template(required_samples=6)
        if not cur.ok:
            return False, cur.message
        return self.compare_templates(stored_template, cur.template, threshold)
