from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

import cv2
import numpy as np


@dataclass
class FaceResult:
    ok: bool
    embedding: Optional[list]
    message: str
    frame: Optional[np.ndarray] = None
    details: Optional[Dict] = None


class FaceAuthenticator:
    def __init__(self, camera_index: int = 0):
        self.camera_index = camera_index
        cascade_path = cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
        self.detector = cv2.CascadeClassifier(cascade_path)

    def is_available(self) -> bool:
        return not self.detector.empty()

    @staticmethod
    def _make_embedding(face_roi: np.ndarray) -> list:
        gray = cv2.cvtColor(face_roi, cv2.COLOR_BGR2GRAY)
        gray = cv2.equalizeHist(gray)
        resized = cv2.resize(gray, (64, 64), interpolation=cv2.INTER_AREA)
        vector = resized.astype("float32").flatten() / 255.0
        norm = float(np.linalg.norm(vector))
        if norm > 0:
            vector = vector / norm
        return vector.tolist()

    @staticmethod
    def _face_details(frame: np.ndarray, faces) -> Dict:
        frame_h, frame_w = frame.shape[:2]
        guide = {
            "cx": frame_w / 2,
            "cy": frame_h / 2,
            "rx": frame_w * 0.18,
            "ry": frame_h * 0.25,
        }
        boxes = [{"x": int(x), "y": int(y), "w": int(w), "h": int(h)} for x, y, w, h in faces]
        return {"boxes": boxes, "guide": guide, "aligned": False}

    @staticmethod
    def draw_alignment_overlay(frame: np.ndarray, result: Optional[FaceResult] = None, progress: float = 0.0) -> np.ndarray:
        output = frame.copy()
        frame_h, frame_w = output.shape[:2]
        guide_c = (int(frame_w / 2), int(frame_h / 2))
        guide_axes = (int(frame_w * 0.18), int(frame_h * 0.25))
        color = (70, 200, 120) if result and result.ok else (80, 160, 255)
        cv2.ellipse(output, guide_c, guide_axes, 0, 0, 360, color, 3)

        if result and result.details:
            for box in result.details.get("boxes", []):
                x, y, w, h = box["x"], box["y"], box["w"], box["h"]
                box_color = (60, 220, 120) if result.ok else (80, 80, 255)
                cv2.rectangle(output, (x, y), (x + w, y + h), box_color, 2)
                cv2.circle(output, (x + w // 2, y + h // 2), 5, box_color, -1)

        bar_w = int(frame_w * 0.42)
        bar_h = 12
        x1 = int((frame_w - bar_w) / 2)
        y1 = frame_h - 34
        cv2.rectangle(output, (x1, y1), (x1 + bar_w, y1 + bar_h), (45, 45, 45), -1)
        cv2.rectangle(output, (x1, y1), (x1 + int(bar_w * min(max(progress, 0.0), 1.0)), y1 + bar_h), color, -1)
        return output

    def extract_embedding(self, frame: np.ndarray) -> FaceResult:
        if self.detector.empty():
            return FaceResult(False, None, "OpenCV face detector is not available.", frame)

        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        faces = self.detector.detectMultiScale(gray, scaleFactor=1.12, minNeighbors=5, minSize=(90, 90))
        details = self._face_details(frame, faces)
        if len(faces) == 0:
            return FaceResult(False, None, "No face detected. Place your face inside the center guide.", frame, details)
        if len(faces) > 1:
            return FaceResult(False, None, "More than one face detected. Keep only one person in the camera.", frame, details)

        x, y, w, h = faces[0]
        frame_h, frame_w = frame.shape[:2]
        face_cx = x + w / 2
        face_cy = y + h / 2
        dx = (face_cx - frame_w / 2) / frame_w
        dy = (face_cy - frame_h / 2) / frame_h
        face_ratio = h / frame_h

        if abs(dx) > 0.11:
            direction = "right" if dx < 0 else "left"
            return FaceResult(False, None, f"Move your face slightly {direction} into the center guide.", frame, details)
        if abs(dy) > 0.14:
            direction = "down" if dy < 0 else "up"
            return FaceResult(False, None, f"Move your face slightly {direction} into the center guide.", frame, details)
        if face_ratio < 0.28:
            return FaceResult(False, None, "Move closer until your face fills the guide.", frame, details)
        if face_ratio > 0.72:
            return FaceResult(False, None, "Move back slightly so your full face fits inside the guide.", frame, details)
        if w < 120 or h < 120:
            return FaceResult(False, None, "Move a little closer so the face image is clear enough.", frame, details)
        pad = int(min(w, h) * 0.12)
        x1 = max(x - pad, 0)
        y1 = max(y - pad, 0)
        x2 = min(x + w + pad, frame.shape[1])
        y2 = min(y + h + pad, frame.shape[0])
        face_roi = frame[y1:y2, x1:x2]
        if face_roi.size == 0:
            return FaceResult(False, None, "Face was detected, but the crop was not readable.", frame, details)
        if float(np.var(cv2.cvtColor(face_roi, cv2.COLOR_BGR2GRAY))) < 90.0:
            return FaceResult(False, None, "Face image is too blurry or dark. Improve lighting and hold still.", frame, details)

        details["aligned"] = True
        return FaceResult(True, self._make_embedding(face_roi), "Aligned face sample captured.", frame, details)

    @staticmethod
    def template_from_samples(samples: list) -> Dict:
        return {
            "embedding": np.mean(np.array(samples), axis=0).tolist(),
            "method": "opencv_haar_guided_multi_sample_64",
            "sample_count": len(samples),
        }

    def verify_embedding(
        self,
        stored_template: Dict,
        current_template: Dict,
        frame: Optional[np.ndarray] = None,
        tolerance: float = 0.72,
    ) -> Tuple[bool, str]:
        embedding = stored_template.get("embedding")
        current = current_template.get("embedding")
        if not embedding:
            return False, "Stored face template missing."
        if not current:
            return False, "Current face sample missing."

        dist = np.linalg.norm(np.array(embedding) - np.array(current))
        replay_guard = True
        if frame is not None:
            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
            replay_guard = float(np.var(gray)) > 80.0

        if dist <= tolerance and replay_guard:
            return True, f"Face verified (score={dist:.3f})"
        if not replay_guard:
            return False, "Liveness check failed. Use live camera footage in good light."
        return False, f"Face mismatch (score={dist:.3f}). Try brighter front lighting, remove glare, and face the camera directly."

    def capture_embedding(self, required_samples: int = 8) -> FaceResult:
        cap = cv2.VideoCapture(self.camera_index)
        if not cap.isOpened():
            return FaceResult(False, None, "Cannot open webcam.")

        samples = []
        last_frame = None
        while len(samples) < required_samples:
            ok, frame = cap.read()
            if not ok:
                break
            last_frame = frame
            result = self.extract_embedding(frame)
            if result.ok and result.embedding:
                samples.append(result.embedding)
        cap.release()

        if len(samples) < required_samples:
            return FaceResult(False, None, "Face capture failed. Keep one face visible.", last_frame)

        return FaceResult(True, self.template_from_samples(samples)["embedding"], "Face captured successfully.", last_frame)

    def verify(self, stored_template: Dict, tolerance: float = 0.72) -> Tuple[bool, str]:
        embedding = stored_template.get("embedding")
        if not embedding:
            return False, "Stored face template missing."

        result = self.capture_embedding(required_samples=5)
        if not result.ok or result.embedding is None:
            return False, result.message

        return self.verify_embedding(stored_template, {"embedding": result.embedding}, result.frame, tolerance)
