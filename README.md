# 🛡️ IOTGuard

> **IOTGuard** is a Python-based simulation of an AI-powered Intrusion Detection System for smart building IoT networks. It encrypts all sensor communication using **AES-256** and uses a **Random Forest ML model** to detect anomalies in real time.

---

## How It Works

IOTGuard runs in two phases:

**Phase 1 — Train the Model**
A labeled dataset trains a Random Forest classifier to tell the difference between normal and suspicious sensor activity.

**Phase 2 — Run the Simulation**
Three simulated sensors (door, motion, temperature) send AES-256 encrypted data to a central hub. The hub decrypts each packet, feeds it into the ML model, and raises an alert if anything looks off.

---

## Features

- 🔒 **AES-256 Encrypted Communication** — all sensor data is encrypted before sending; intercepted traffic is unreadable
- 🤖 **ML-Based Anomaly Detection** — goes beyond simple rules using a trained Random Forest classifier
- ⚡ **Real-Time Alerts** — the hub flags suspicious activity the moment it's detected
- 🧩 **Easy to Extend** — add new sensors with minimal effort

---

## Project Structure

```
iotguard/
├── phase_1_model_training/
│   ├── data.csv               # Training dataset
│   └── train_model.py         # Model training script
│
├── phase_2_simulation/
│   ├── hub_server.py          # Central IDS hub
│   ├── sensor_door.py         # Door sensor node
│   ├── sensor_motion.py       # Motion sensor node
│   └── sensor_temp.py         # Temperature sensor node
│
├── model_pipeline.joblib      # Generated after training
├── label_encoder.joblib       # Generated after training
├── requirements.txt
└── README.md
```

---

## Getting Started

### 1. Install Dependencies

```bash
git clone https://github.com/yourusername/iotguard.git
cd iotguard

python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

### 2. Train the Model *(run once)*

```bash
cd phase_1_model_training
python train_model.py
```

```
Training complete.
Model saved → ../model_pipeline.joblib
```

### 3. Start the Hub

```bash
cd phase_2_simulation
python hub_server.py
```

```
[IOTGuard] Listening on 127.0.0.1:9999 ...
```

### 4. Start the Sensors

Open a separate terminal for each:

```bash
python sensor_door.py
python sensor_motion.py
python sensor_temp.py
```

### 5. Watch the Results

```
[Door-001]   Reading: Door=1.0   → Normal ✓
[Motion-001] Reading: Motion=1.0 → Normal ✓
[Temp-001]   Reading: Temp=22.4  → Normal ✓
```

---

## Testing an Anomaly

To force an alert, open `hub_server.py`, find `get_time_features()`, and temporarily add:

```python
def get_time_features(timestamp):
    time_of_day = 'Night'   # Force night mode for testing
    return time_of_day, day_of_week
```

Rerun the hub — sensor activity will now trigger an alert:

```
!!! ALERT — Anomaly Detected: Door-001 !!!
```

Remove the override when done.

---

## Tech Stack

- Python 3.10+
- Scikit-learn — Random Forest classifier
- Cryptography — AES-256 CBC encryption
- Socket & Threading — multi-sensor network simulation
- Joblib — model serialization

---

## Roadmap

- [ ] Live web dashboard (Flask + WebSocket)
- [ ] Per-sensor authentication certificates
- [ ] Support for real IoT hardware (Raspberry Pi / ESP32)
- [ ] Exportable incident logs

---

## License

Released for educational purposes. Free to use and adapt with attribution.