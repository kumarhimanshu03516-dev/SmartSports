# Community Sports Facility — Smart Booking System

Booking dashboard, admin panel, and student/admin auth for a college sports
facility (courts, fields, gyms), built for [hackathon name / track — H1].

## Known scope choice: backend not yet database-backed

**This is the one thing we'd fix first if we kept building.** Auth
(`app.py`) is server-side and real — passwords are salted/hashed and stored
in a small JSON file (`data/users.json`), sessions are server-issued tokens.
But **bookings, occupancy, and fairness history are not**: they live in the
browser's `localStorage`/`sessionStorage`, not in a database behind the API.

Concretely, that means:

- **Not shared across devices or browsers.** Each browser has its own copy
  of the booking grid. Two people on two different laptops don't see each
  other's bookings.
- **No real concurrency handling.** Two people racing to book "the same"
  slot at once isn't resolved with a lock or a transaction — we listen for
  the browser's `storage` event and force a `location.reload()` when
  another tab on the *same* browser changes the data. That keeps one
  person's tabs in sync; it does nothing for two different users on two
  different machines hitting the same slot simultaneously.
- **No server-side validation of booking writes.** Fairness limits (2/day),
  slot conflicts, etc. are enforced in client JS against `localStorage`, so
  they're a UX guardrail, not a security boundary.

This was a deliberate scope call for a live demo — it made same-device
multi-tab sync trivial and let us spend the hackathon time on the
booking/fairness/forecasting logic itself — but it's the first thing that
would need to move server-side (bookings + fairness history in the same
JSON-file or real-DB store `app.py` already uses for users, with the
`storage`-event reload replaced by a proper write-conflict response from
the API) before this could run for real, multi-device users.

## What's real vs. simulated

Being upfront about this so it's clear what's a genuine integration and what's
a stand-in for the hackathon build:

| Feature | Status | Notes |
|---|---|---|
| Auth (student/admin) | **Real, server-backed** | Salted/hashed passwords + server-issued session tokens (`app.py` → `data/users.json`). |
| Bookings, occupancy, fairness history | **Client-side only** (see above) | Lives in `localStorage`/`sessionStorage`, not behind the API. Not shared across devices; no real write-conflict handling. |
| **PwD priority access** | **Real, weighted** | See below. |
| Weather (outdoor booking guidance) | **Real** | Live conditions fetched for Bhubaneswar. |
| Demand forecast | **Real, model-based** | EWMA + trend-corrected projection over booking history (see `app.py`). |
| Live occupancy sensors | **Simulated** | See below. |
| Energy optimization figures (kWh) | **Simulated** | Per-facility lighting/HVAC draw is a fixed estimate, not metered — but the *scheduling logic* (which hours to consolidate) runs on the real booking dataset. |

## Occupancy sensing (simulated)

The "Live Occupancy Sensors" panel on the booking dashboard is a **simulated
sensor feed**, not a real people-counter. It's clearly labeled in the UI
("Simulated IoT feed") and in code (`tickSensors()` in `booking-dashboard.html`).

**How the simulation works:** an "Expected" occupancy is derived from real
booking data; an "Actual sensor" reading is a synthetic value that drifts
toward Expected with random jitter and occasional crowding spikes
(`Math.random()`-driven). When the synthetic reading crosses a per-space
capacity threshold, the UI flags overcrowding — the same alerting behavior a
real sensor feed would trigger.

**Real integration path:** the alert logic, thresholds, and UI are written
to be data-source agnostic — `tickSensors()` is the only place that would
need to change. In a real deployment, that function's body would be replaced
with a fetch/websocket read from one of:

- **BLE or IR beacon-based people-counters** mounted at each space's
  entrance, aggregated server-side into a per-space headcount, or
- **A lightweight CV headcount model** (e.g. a small YOLO variant + simple
  tracking) running on existing security/CCTV camera feeds, sampled every
  few seconds and exposed via a small inference endpoint.

Everything downstream — capacity thresholds, badge states, the
"hold new check-ins" guidance — would work unchanged against either real
data source.

## PwD priority access

`userType` (Student / Women / PwD / Faculty / Community) is captured at
signup and travels with every booking and fairness record — but until this
pass, it wasn't doing anything for PwD users beyond being a label. Two
concrete mechanisms now act on it:

1. **Priority weight in the AI slot recommender.** PwD accounts get a fixed,
   disclosed `PWD_PRIORITY_BONUS` (+12%) on top of the existing recency-based
   fairness bonus everyone gets, both client-side (`fairnessStats()` in
   `booking-dashboard.html`) and server-side (`recommend_slot()` in
   `app.py`, which also reports `pwd_priority_applied` and a
   human-readable reason in its response). Booking quotas themselves are
   unchanged — this affects ranking, not how many slots anyone can hold.
2. **Accessible-hours nudge.** Signed-in PwD users see a banner on the
   dashboard explaining the priority weighting, and the AI planner's goal
   defaults to "Prefer accessible daytime timing" for them (still
   changeable) instead of silently leaving them on the generic default.

This is still a fixed, hackathon-scope weight rather than a full
accessibility system (e.g. no reserved/blocked accessible slots, no
staff-side accommodation workflow) — but it's now a real, disclosed number
in the ranking model rather than an unused field.

## Running locally

1. `python app.py` (serves the API on `http://127.0.0.1:8000`)
2. Open `index.html` in a browser (or serve the static files) — student/admin
   login and booking pages call the API at that address.
