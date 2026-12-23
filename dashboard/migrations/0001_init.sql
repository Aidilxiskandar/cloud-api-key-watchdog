-- Detections logged by the VS Code extension.
-- Secret values are never stored: detected_key and every findings[].matchedText
-- are redacted by the Worker before insert.
CREATE TABLE IF NOT EXISTS detections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  machine_id TEXT,
  filename TEXT NOT NULL,
  status TEXT NOT NULL,
  detection_method TEXT,
  detected_key TEXT,
  entropy_score REAL,
  timestamp TEXT,
  received_at TEXT NOT NULL,
  findings TEXT -- JSON array, redacted
);

CREATE INDEX IF NOT EXISTS idx_detections_machine_id ON detections (machine_id);
CREATE INDEX IF NOT EXISTS idx_detections_timestamp ON detections (timestamp);
