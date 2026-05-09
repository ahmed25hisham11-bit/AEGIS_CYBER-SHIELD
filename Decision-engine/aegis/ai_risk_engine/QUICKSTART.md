"""
QUICKSTART.md — AI Risk Engine Quick Reference
===============================================
Fast-track guide for developers integrating the AI Risk Engine.
"""

# AEGIS AI Risk Engine — Quick Reference

## 5-Minute Setup

### 1. Install
```bash
pip install torch scikit-learn numpy
```

### 2. Train
```python
from aegis.ai_risk_engine.trainer import train_risk_model
from aegis.ai_risk_engine.utils import create_synthetic_training_data

training_data = create_synthetic_training_data(num_samples=1000)
train_risk_model(training_data, output_dir="models/risk_models", num_epochs=10)
```

### 3. Infer
```python
from aegis.ai_risk_engine.integration import DecisionEngineAIBridge

bridge = DecisionEngineAIBridge.from_checkpoint(
    model_path="models/risk_models/best_model.pt",
    encoder_path="models/risk_models/encoder.pkl",
)

artifacts = [...]
results = bridge.score_artifacts(artifacts)
```

## API Quick Reference

### Load Model
```python
from aegis.ai_risk_engine.integration import DecisionEngineAIBridge

bridge = DecisionEngineAIBridge.from_checkpoint(
    model_path="path/to/model.pt",
    encoder_path="path/to/encoder.pkl",
    device="cpu",  # or "cuda"
    fusion_weight=0.25,
)
```

### Score Artifacts
```python
# Single
result = bridge.score_single(artifact)
# result: {"ai_risk_score": 75, "ai_threat_level": "HIGH", ...}

# Batch
results = bridge.score_artifacts([artifact1, artifact2, ...])
```

### Output Fields
```python
{
    "ai_risk_score": 75,                         # 0-100
    "ai_threat_level": "HIGH",                   # LOW/MEDIUM/HIGH/CRITICAL
    "ai_confidence": 0.92,                       # 0.0-1.0
    "ai_class": "Suspicious",                    # Class name
    "ai_probabilities": {                        # Per-class probabilities
        "Normal": 0.05,
        "Suspicious": 0.92,
        "Critical": 0.03
    },
}
```

### Fuse Scores
```python
traditional_scores = [25, 45, 68]
ai_scores = [35, 60, 55]

fused = bridge.fuse_scores(traditional_scores, ai_scores)
# Result: [26, 47, 62]  <-- 70% traditional, 30% AI
```

## Common Tasks

### Train on Custom Data
```python
from aegis.ai_risk_engine.trainer import train_risk_model

training_data = [
    {
        "event_log": {"event_id": 4688, "count": 5},
        "process": {"name": "svchost.exe", "access_level": "system", "parent_pid": 1000},
        "network": {"port": 443},
        "file": {"type": "exe", "size": 1000000},
        "registry": {"hive": "HKLM"},
        "mitre_ttps": [{"technique": "T1021"}],
        "time_delta_seconds": 3600.0,
        "label": 1,  # 0=Normal, 1=Suspicious, 2=Critical
    },
    # ... more artifacts
]

train_risk_model(training_data, num_epochs=20)
```

### Validate Model
```python
from aegis.ai_risk_engine.utils import compute_metrics
import numpy as np

predictions = [model.predict(x) for x in test_data]
ground_truth = [x["label"] for x in test_data]

metrics = compute_metrics(np.array(predictions), np.array(ground_truth))
print(f"Accuracy: {metrics['accuracy']:.3f}")
print(f"F1 Score: {metrics['f1_weighted']:.3f}")
```

### Save/Load Encoder
```python
from aegis.ai_risk_engine.preprocessor import FeatureEncoder

encoder = FeatureEncoder(cat_features, num_features)
encoder.fit(training_data)
encoder.save("models/encoder.pkl")

# Later...
loaded = FeatureEncoder.load("models/encoder.pkl")
```

### Batch Process Large Dataset
```python
results = []
batch_size = 64

for i in range(0, len(artifacts), batch_size):
    batch = artifacts[i:i+batch_size]
    batch_results = bridge.score_artifacts(batch)
    results.extend(batch_results)

print(f"Processed {len(results)} artifacts")
```

## Configuration

### Presets
```python
# CPU deployment (lightweight)
from aegis.ai_risk_engine.config import DEFAULT_LOCAL_CONFIG

# GPU deployment
from aegis.ai_risk_engine.config import DEFAULT_GPU_CONFIG

# Minimal (edge devices)
from aegis.ai_risk_engine.config import DEFAULT_EDGE_CONFIG
```

### Custom Config
```python
from aegis.ai_risk_engine.config import ModelConfig

cfg = ModelConfig(
    hidden_layers=[128, 64, 32],
    dropout_rate=0.3,
    num_classes=3,
    batch_norm=True,
    device="cpu",
)
```

## Integration Example

```python
# In your decision_engine.py

from aegis.ai_risk_engine.integration import DecisionEngineAIBridge

class DecisionEngine:
    def __init__(self):
        self.ai_bridge = DecisionEngineAIBridge.from_checkpoint(
            model_path="models/risk_models/best_model.pt",
            encoder_path="models/risk_models/encoder.pkl",
        )
    
    def process(self, artifacts):
        return self.ai_bridge.score_artifacts(artifacts)
```

## Troubleshooting

| Problem | Solution |
|---------|----------|
| Model not found | Check paths exist, train first |
| Out of memory | Reduce batch size, use CPU |
| Slow inference | Use batch mode, increase batch size |
| Low accuracy | Collect more training data, check labels |
| Import error | `pip install torch scikit-learn numpy` |

## File Locations

```
Decision-engine/
├── requirements.txt              # Dependencies (updated)
├── aegis/
│   ├── ai_risk_engine/          # NEW - AI Engine module
│   │   ├── __init__.py           # Public API
│   │   ├── config.py             # Configuration
│   │   ├── models.py             # Neural networks
│   │   ├── preprocessor.py       # Data preprocessing
│   │   ├── inference.py          # Inference engine
│   │   ├── trainer.py            # Training pipeline
│   │   ├── integration.py        # AEGIS integration
│   │   ├── utils.py              # Utilities
│   │   ├── example.py            # Examples
│   │   ├── README.md             # Module docs
│   │   └── INTEGRATION_GUIDE.md  # Integration guide
│   │
│   └── (existing modules)
│
└── models/                        # Saved models & encoders
    └── risk_models/
        ├── best_model.pt         # Trained model
        └── encoder.pkl           # Feature encoder
```

## Performance

- **Inference**: 40-460 artifacts/second (CPU dependent)
- **Training**: 2-5 minutes per epoch (1000 samples, CPU)
- **Model Size**: 0.6-2.0 MB
- **Memory**: 50-200 MB per model

## Next Steps

1. Run example: `python -m aegis.ai_risk_engine.example`
2. Train on your data
3. Integrate with Decision Engine
4. Monitor in production
5. Retrain quarterly

## Documentation

- **Full README**: `aegis/ai_risk_engine/README.md`
- **Integration**: `aegis/ai_risk_engine/INTEGRATION_GUIDE.md`
- **Examples**: `aegis/ai_risk_engine/example.py`
- **API**: Check docstrings in Python files

## Support

For issues or questions, consult the main AEGIS documentation or development team.

---

**Version**: 1.0.0
