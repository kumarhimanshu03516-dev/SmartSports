"""Local server for the SOA Smart Sports Facility demo.

Run with: python app.py
Then open: http://127.0.0.1:8000
"""

from __future__ import annotations

from importlib.resources import path
import hashlib
import hmac
import json
import mimetypes
import re
import secrets
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# Auth: server-side password storage + session tokens
# ---------------------------------------------------------------------------
# Passwords never touch the browser's localStorage/JS in plain text, and the
# admin password is never hardcoded in client-side source. Everything below
# lives only on the server, in a small JSON file used as a lightweight user
# store (fine for a hackathon demo; swap for a real database for production).

DB_PATH = ROOT / "data" / "users.json"
DB_LOCK = threading.Lock()

SESSIONS: dict[str, dict[str, object]] = {}
SESSION_TTL_SECONDS = 8 * 60 * 60  # 8-hour session

PBKDF2_ITERATIONS = 200_000
REG_PATTERN = re.compile(r"^[A-Za-z0-9\-]{3,32}$")
VALID_USER_TYPES = {"Student", "Women", "PwD", "Faculty", "Community"}


def _hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{salt.hex()}${digest.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
    except ValueError:
        return False
    salt = bytes.fromhex(salt_hex)
    expected = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return hmac.compare_digest(expected.hex(), digest_hex)


def _load_db() -> dict[str, object]:
    with DB_LOCK:
        if not DB_PATH.exists():
            return {"admin": None, "students": []}
        return json.loads(DB_PATH.read_text(encoding="utf-8"))


def _save_db(db: dict[str, object]) -> None:
    with DB_LOCK:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        DB_PATH.write_text(json.dumps(db, indent=2), encoding="utf-8")


def _bootstrap_admin_if_needed() -> None:
    """Create a one-time admin account with a random password on first run.

    No admin credential is ever hardcoded in this repo. The generated
    password is only ever shown once, in this console output.
    """
    db = _load_db()
    if db.get("admin"):
        return
    temp_password = secrets.token_urlsafe(9)
    db["admin"] = {"username": "admin", "password": _hash_password(temp_password)}
    db.setdefault("students", [])
    _save_db(db)
    print("=" * 64)
    print("No admin account found - a one-time admin password was created:")
    print(f"    username: admin")
    print(f"    password: {temp_password}")
    print("Log in once with this, then set a new password from the Admin panel.")
    print("(This password is stored only as a salted hash in data/users.json")
    print(" and will not be printed again.)")
    print("=" * 64)


def _create_session(role: str, **claims: object) -> str:
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {"role": role, "expires": time.time() + SESSION_TTL_SECONDS, **claims}
    return token


def _get_session(token: str | None) -> dict[str, object] | None:
    if not token:
        return None
    session = SESSIONS.get(token)
    if not session:
        return None
    if float(session["expires"]) < time.time():
        SESSIONS.pop(token, None)
        return None
    return session


def _bearer_token(handler: "SportsHandler") -> str | None:
    auth = handler.headers.get("Authorization", "")
    return auth[7:] if auth.startswith("Bearer ") else None


def admin_login(payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    name = str(payload.get("name", "")).strip()
    password = str(payload.get("password", ""))
    if not name or not password:
        return 400, {"error": "Admin name and password are required."}
    db = _load_db()
    admin = db.get("admin")
    if not admin or not _verify_password(password, admin["password"]):
        return 401, {"error": "Incorrect admin password."}
    token = _create_session("admin", name=name)
    return 200, {"token": token, "name": name}


def admin_change_password(handler: "SportsHandler", payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    session = _get_session(_bearer_token(handler))
    if not session or session["role"] != "admin":
        return 401, {"error": "Admin session required."}
    current = str(payload.get("current_password", ""))
    new = str(payload.get("new_password", ""))
    if len(new) < 8:
        return 400, {"error": "New password must be at least 8 characters."}
    db = _load_db()
    admin = db.get("admin")
    if not admin or not _verify_password(current, admin["password"]):
        return 401, {"error": "Current password is incorrect."}
    admin["password"] = _hash_password(new)
    _save_db(db)
    return 200, {"ok": True}


def student_login(payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    reg = str(payload.get("reg", "")).strip()
    password = str(payload.get("password", ""))
    if not reg or not password:
        return 400, {"error": "Registration number and password are required."}
    db = _load_db()
    student = next((s for s in db.get("students", []) if s["reg"] == reg), None)
    if not student or not _verify_password(password, student["password"]):
        return 401, {"error": "Invalid registration number or password."}
    token = _create_session(
        "student", name=student["name"], reg=student["reg"], userType=student["userType"]
    )
    return 200, {
        "token": token, "name": student["name"], "reg": student["reg"],
        "userType": student["userType"],
    }


def student_register(handler: "SportsHandler", payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    session = _get_session(_bearer_token(handler))
    if not session or session["role"] != "admin":
        return 401, {"error": "Admin session required."}
    name = str(payload.get("name", "")).strip()
    reg = str(payload.get("reg", "")).strip()
    password = str(payload.get("password", ""))
    user_type = str(payload.get("userType", "Student")).strip()
    if not name or not reg or not password:
        return 400, {"error": "Name, registration number and password are required."}
    if not REG_PATTERN.match(reg):
        return 400, {"error": "Registration number must be 3-32 letters, digits or hyphens."}
    if len(password) < 6:
        return 400, {"error": "Password must be at least 6 characters."}
    if user_type not in VALID_USER_TYPES:
        return 400, {"error": "Invalid user type."}
    db = _load_db()
    students = db.setdefault("students", [])
    if any(s["reg"] == reg for s in students):
        return 409, {"error": "A student with that registration number already exists."}
    students.append({
        "name": name, "reg": reg, "password": _hash_password(password), "userType": user_type,
    })
    _save_db(db)
    return 200, {"ok": True}


def admin_list_students(handler: "SportsHandler") -> tuple[int, dict[str, object]]:
    session = _get_session(_bearer_token(handler))
    if not session or session["role"] != "admin":
        return 401, {"error": "Admin session required."}
    db = _load_db()
    students = [
        {"name": s["name"], "reg": s["reg"], "userType": s["userType"]}
        for s in db.get("students", [])
    ]
    return 200, {"students": students}


def admin_reset_student_password(handler: "SportsHandler", payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    session = _get_session(_bearer_token(handler))
    if not session or session["role"] != "admin":
        return 401, {"error": "Admin session required."}
    reg = str(payload.get("reg", "")).strip()
    new_password = str(payload.get("new_password", ""))
    if len(new_password) < 6:
        return 400, {"error": "Password must be at least 6 characters."}
    db = _load_db()
    student = next((s for s in db.get("students", []) if s["reg"] == reg), None)
    if not student:
        return 404, {"error": "No student with that registration number."}
    student["password"] = _hash_password(new_password)
    _save_db(db)
    return 200, {"ok": True}


def admin_remove_student(handler: "SportsHandler", payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    session = _get_session(_bearer_token(handler))
    if not session or session["role"] != "admin":
        return 401, {"error": "Admin session required."}
    reg = str(payload.get("reg", "")).strip()
    db = _load_db()
    students = db.get("students", [])
    remaining = [s for s in students if s["reg"] != reg]
    if len(remaining) == len(students):
        return 404, {"error": "No student with that registration number."}
    db["students"] = remaining
    _save_db(db)
    return 200, {"ok": True}


def logout(handler: "SportsHandler") -> tuple[int, dict[str, object]]:
    token = _bearer_token(handler)
    if token:
        SESSIONS.pop(token, None)
    return 200, {"ok": True}


def whoami(handler: "SportsHandler") -> tuple[int, dict[str, object]]:
    session = _get_session(_bearer_token(handler))
    if not session:
        return 401, {"error": "Not signed in."}
    return 200, {k: v for k, v in session.items() if k != "expires"}
WEATHER_URL = (
    "https://api.open-meteo.com/v1/forecast?latitude=20.2961&longitude=85.8245"
    "&current=temperature_2m,relative_humidity_2m,apparent_temperature,"
    "precipitation,weather_code,wind_speed_10m&timezone=Asia%2FKolkata"
)
WEATHER_CACHE: dict[str, object] = {"updated": 0.0, "payload": None}
WEATHER_LABELS = {
    0: "Clear sky", 1: "Mostly clear", 2: "Partly cloudy", 3: "Overcast",
    45: "Foggy", 48: "Foggy", 51: "Light drizzle", 53: "Drizzle",
    55: "Heavy drizzle", 61: "Light rain", 63: "Rain", 65: "Heavy rain",
    80: "Rain showers", 81: "Rain showers", 82: "Heavy showers",
    95: "Thunderstorm", 96: "Thunderstorm", 99: "Thunderstorm",
}


def weather_payload() -> dict[str, object]:
    """Get current Bhubaneswar weather; cache it for ten minutes."""
    if WEATHER_CACHE["payload"] and time.time() - float(WEATHER_CACHE["updated"]) < 600:
        return WEATHER_CACHE["payload"]  # type: ignore[return-value]

    try:
        with urlopen(WEATHER_URL, timeout=8) as response:
            current = json.load(response)["current"]
        code = int(current["weather_code"])
        rain_risk = code >= 51 or float(current["precipitation"]) > 0
        unsafe = code >= 80 or float(current["wind_speed_10m"]) >= 35
        guidance = (
            "Outdoor sessions should move indoors or be rescheduled."
            if unsafe else "Carry rain protection and check the field before play."
            if rain_risk else "Outdoor fields are suitable for play."
        )
        payload = {
            "city": "Bhubaneswar", "temperature": round(float(current["temperature_2m"])),
            "feels_like": round(float(current["apparent_temperature"])),
            "humidity": int(current["relative_humidity_2m"]),
            "wind": round(float(current["wind_speed_10m"])),
            "condition": WEATHER_LABELS.get(code, "Local conditions available"),
            "guidance": guidance, "outdoor_safe": not unsafe,
            "updated_at": current.get("time"), "source": "Open-Meteo",
        }
        WEATHER_CACHE.update(updated=time.time(), payload=payload)
        return payload
    except Exception:
        # The UI remains usable if the device is offline or the provider is unavailable.
        return {
            "city": "Bhubaneswar", "temperature": None, "condition": "Weather unavailable",
            "guidance": "Connect to the internet to check outdoor-playing conditions.",
            "outdoor_safe": None, "source": "Offline fallback",
        }


def recommend_slot(payload: dict[str, object]) -> dict[str, object]:
    """Rank free slots using the live booking pattern and the user's priority.

    This lightweight explainable model is intentionally dependency-free: it
    estimates demand from the facility's actual schedule and known peak-hour
    patterns, then makes the scoring visible in its response. PwD accounts
    additionally get a fixed, disclosed priority weight on top of the usual
    recency-based fairness bonus (see PWD_PRIORITY_BONUS client-side) — this
    is the concrete mechanism behind the "transparent access rules for
    persons with disabilities" requirement, not just a UI label.
    """
    slots = payload.get("slots", [])
    goal = str(payload.get("goal", "quiet"))
    category = str(payload.get("category", "courts"))
    profile = payload.get("profile") if isinstance(payload.get("profile"), dict) else {}
    fairness = payload.get("fairness") if isinstance(payload.get("fairness"), dict) else {}
    user_type = str(profile.get("type", "Student"))
    # Cap raised from 0.18 to 0.3 to make room for the fixed PwD priority
    # weight (PWD_PRIORITY_BONUS in booking-dashboard.html) stacked on top
    # of the recency-based fairness bonus every user type gets. If the
    # client is older and never sends a PwD-aware bonus, this still behaves
    # exactly as before for non-PwD users.
    fairness_bonus = max(0.0, min(0.3, float(fairness.get("bonus", 0) or 0)))
    is_pwd_priority = user_type == "PwD" and fairness_bonus > 0
    if not isinstance(slots, list):
        return {"error": "Invalid booking data"}

    category_slots = [s for s in slots if s.get("category") == category]
    if not category_slots:
        return {"error": "No schedule data available for this facility."}

    hourly_total: dict[int, int] = {}
    hourly_used: dict[int, int] = {}
    for slot in category_slots:
        hour = int(slot.get("hour", 0))
        hourly_total[hour] = hourly_total.get(hour, 0) + 1
        if slot.get("type") != "free":
            hourly_used[hour] = hourly_used.get(hour, 0) + 1

    ranked: list[tuple[float, dict[str, object], list[str]]] = []
    for slot in category_slots:
        if slot.get("type") != "free":
            continue
        hour = int(slot.get("hour", 0))
        base_load = hourly_used.get(hour, 0) / max(hourly_total.get(hour, 1), 1)
        peak_penalty = 0.22 if hour in (17, 18) else 0.12 if hour in (16, 19) else 0
        predicted_load = min(0.98, base_load + peak_penalty)
        score = predicted_load * 100
        reasons = [f"predicted occupancy is {round(predicted_load * 100)}%"]

        if fairness_bonus > 0:
            score *= (1.0 - fairness_bonus)
            if is_pwd_priority:
                reasons.append(f"fairness adjustment +{round(fairness_bonus * 100)}% including a fixed PwD accessibility priority weight, based on recent access parity")
            else:
                reasons.append(f"fairness adjustment +{round(fairness_bonus * 100)}% for {user_type} based on recent access parity")

        if goal == "energy":
            score += 25 if hour in (8, 9, 18, 19) else -18 if 12 <= hour <= 16 else 5
            reasons.append("midday slots reduce lighting and cooling demand" if 12 <= hour <= 16 else "avoids the most energy-efficient operating window")
        elif goal == "accessible":
            score += 30 if hour < 9 or hour > 16 else -12
            reasons.append("daytime timing supports easier campus access" if 9 <= hour <= 16 else "outside the preferred accessible daytime window")
        elif goal == "fair":
            score += 18 if hour in (17, 18) else -8
            reasons.append("moves demand away from the busiest student hours" if hour not in (17, 18) else "this is a popular shared-access period")
        else:
            reasons.append("uses the lowest predicted crowd level")
        ranked.append((score, slot, reasons))

    if not ranked:
        return {"error": "No free slots are available in this category."}
    score, slot, reasons = min(ranked, key=lambda item: item[0])
    confidence = max(55, min(95, round(90 - score * 0.35)))
    return {
        "recommendation": {"day": slot.get("day"), "hour": slot.get("hour"), "category": category},
        "confidence": confidence, "goal": goal, "reasons": reasons,
        "model": "Explainable demand-ranking + bounded fairness model",
        "fairness": {"user_type": user_type, "bonus": round(fairness_bonus, 4), "pwd_priority_applied": is_pwd_priority},
    }


def forecast_demand(payload: dict[str, object]) -> dict[str, object]:
    """Forecast next week's demand per (weekday, hour) slot from booking history.

    This is intentionally a simple, explainable time-series model rather than
    a black-box ML system, which fits a hackathon-scale demo:

    1. Seasonal baseline - each (day-of-week, hour) slot gets an
       exponentially recency-weighted average of past occupancy, i.e. an
       EWMA over the weekly-seasonal history for that exact slot.
    2. Trend correction - a simple ordinary-least-squares regression of
       occupancy against recency is fit per slot and projected one week
       ahead, so a slot trending busier/quieter over the lookback window is
       nudged accordingly.
    3. Confidence - derived from how much history exists for that slot and
       how consistent (low-variance) that history is, so sparse or noisy
       slots are honestly reported as lower-confidence.
    """
    records = payload.get("history", [])
    category = str(payload.get("category", "courts"))
    if not isinstance(records, list) or not records:
        return {"error": "No booking history available to forecast from."}

    buckets: dict[tuple[str, int], list[tuple[float, float]]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        try:
            day = str(rec["day"])
            hour = int(rec["hour"])
            recency = max(0.0, float(rec.get("recency", 0)))
            occupied = 1.0 if rec.get("occupied") else 0.0
        except (KeyError, TypeError, ValueError):
            continue
        buckets.setdefault((day, hour), []).append((recency, occupied))

    if not buckets:
        return {"error": "Booking history was not in a usable format."}

    DECAY = 0.93  # exponential recency weighting (older days count for less)
    HORIZON_DAYS = 7  # project one week ahead of the most recent data point
    TREND_DAMPING = 0.35  # damp the projected trend so noisy slopes don't dominate

    forecasts: list[dict[str, object]] = []
    for (day, hour), obs in buckets.items():
        n = len(obs)

        # 1. Seasonal baseline: EWMA of this slot's occupancy history
        weights = [DECAY ** recency for recency, _ in obs]
        weight_total = sum(weights)
        baseline = sum(w * o for w, (_, o) in zip(weights, obs)) / weight_total

        # 2. Trend correction: least-squares slope of occupancy vs. recency
        mean_r = sum(r for r, _ in obs) / n
        mean_o = sum(o for _, o in obs) / n
        var_r = sum((r - mean_r) ** 2 for r, _ in obs)
        cov_ro = sum((r - mean_r) * (o - mean_o) for r, o in obs)
        slope = (cov_ro / var_r) if var_r > 1e-9 else 0.0
        # recency counts down toward "now"; projecting forward means moving
        # further negative, so flip the sign when applying the horizon
        trend = -slope * HORIZON_DAYS * TREND_DAMPING

        predicted = max(0.03, min(0.97, baseline + trend))

        # 3. Confidence: sample size + how consistent the history is
        variance = sum((o - baseline) ** 2 for _, o in obs) / n
        consistency = max(0.0, 1 - variance * 4)
        sample_confidence = min(1.0, n / 6)
        confidence = round(100 * (0.55 * consistency + 0.45 * sample_confidence))
        confidence = max(50, min(97, confidence))

        forecasts.append({
            "day": day, "hour": hour, "category": category,
            "predicted_demand": round(predicted * 100),
            "confidence": confidence,
            "samples": n,
        })

    forecasts.sort(key=lambda f: f["predicted_demand"], reverse=True)
    return {
        "category": category,
        "model": "Weighted seasonal average + linear trend (explainable time-series forecast)",
        "lookback_days": round(max((r for obs in buckets.values() for r, _ in obs), default=0)),
        "forecast": forecasts,
    }


class SportsHandler(SimpleHTTPRequestHandler):
    """Serve the dashboard and the JSON APIs from this project's folder."""

    def translate_path(self, path: str) -> str:
        requested = path.split("?", 1)[0].lstrip("/") or "index.html"
        target = (ROOT / requested).resolve()
        if ROOT not in target.parents and target != ROOT:
            return str(ROOT / "index.html")
        return str(target)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-cache")
        # Permissive CORS so the front-end works whether it's opened via this
        # server, file://, or a separate dev server (e.g. VS Code Live Server).
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        super().end_headers()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.end_headers()

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, object] | None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        payload = json.loads(raw or b"{}")
        return payload if isinstance(payload, dict) else None

    def do_GET(self) -> None:  # noqa: N802
        route = self.path.split("?", 1)[0]
        if route.startswith("/data/"):
            # Never serve the password-hash store as a static file.
            self._send_json(404, {"error": "Not found"})
            return
        if route == "/api/weather":
            self._send_json(200, weather_payload())
            return
        if route == "/api/auth/whoami":
            status, result = whoami(self)
            self._send_json(status, result)
            return
        if route == "/api/admin/students":
            status, result = admin_list_students(self)
            self._send_json(status, result)
            return
        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802
        route = self.path.split("?", 1)[0]

        # Auth and admin-management routes each carry their own status code,
        # since login failures should be 401s rather than the generic 200
        # the AI endpoints use.
        auth_routes = {
            "/api/auth/admin-login": lambda p: admin_login(p),
            "/api/auth/admin-change-password": lambda p: admin_change_password(self, p),
            "/api/auth/student-login": lambda p: student_login(p),
            "/api/auth/student-register": lambda p: student_register(self, p),
            "/api/auth/logout": lambda p: logout(self),
            "/api/admin/students/remove": lambda p: admin_remove_student(self, p),
            "/api/admin/students/reset-password": lambda p: admin_reset_student_password(self, p),
        }
        if route in auth_routes:
            try:
                payload = self._read_json_body()
                if payload is None:
                    self._send_json(400, {"error": "JSON body must be an object"})
                    return
                status, result = auth_routes[route](payload)
                self._send_json(status, result)
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON request"})
            except Exception as exc:
                self._send_json(500, {"error": f"Server error: {exc}"})
            return

        if route == "/api/ai/recommendation":
            handler = recommend_slot
        elif route == "/api/ai/forecast":
            handler = forecast_demand
        else:
            self._send_json(404, {"error": "API route not found"})
            return

        try:
            payload = self._read_json_body()
            if payload is None:
                self._send_json(400, {"error": "JSON body must be an object"})
                return
            result = handler(payload)
            self._send_json(200, result)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON request"})
        except Exception as exc:
            # Keep API failures JSON so the browser never tries to parse an HTML
            # traceback/error page as JSON.
            self._send_json(500, {"error": f"Server error: {exc}"})


if __name__ == "__main__":
    _bootstrap_admin_if_needed()
    print(f"SOA Smart Sports is running at http://127.0.0.1:8000/")
    print(f"Serving files from: {ROOT}")
    ThreadingHTTPServer(("127.0.0.1", 8000), SportsHandler).serve_forever()