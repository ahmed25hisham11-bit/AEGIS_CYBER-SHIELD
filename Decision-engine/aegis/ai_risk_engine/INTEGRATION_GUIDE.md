"""
INTEGRATION_GUIDE.md — AEGIS AI Risk Engine Integration
=======================================================
Step-by-step guide to integrate the Deep Learning Risk Scoring Engine
into your AEGIS Phase 7 (Risk Fusion Engine).
"""

# AEGIS AI Risk Engine — Integration Guide

## Overview

This guide walks through integrating the new AI Risk Engine into your existing AEGIS Decision Engine. The AI engine augments Phase 7 (Risk Fusion) with Deep Learning-based risk scoring.

## Architecture

```
Phase 4/5: Forensic Analysis
  ↓ (JSON artifacts)
  ├─→ Traditional Risk Engine
  │   └─→ Rule-based scoring
  │
  └─→ AI Risk Engine  ← NEW
      ├─→ Preprocessing
      ├─→ Neural Network Model
      ├─→ Risk Score (0-100)
      └─→ Threat Level Classification
      
Phase 7: Risk Fusion
  ↓
  ├─→ Traditional Score
  ├─→ AI Score           ← NEW
  └─→ Fused Score (optional)
  
Output: Enhanced Decision Intelligence
```

## Step 1: Install Dependencies

Update your requirements.txt (already done):

```bash
pip install -r Decision-engine/requirements.txt
```

New packages:
- **torch** (PyTorch) — Neural network framework
- **scikit-learn** — Preprocessing and metrics
- **numpy** — Numerical computing

**Size**: ~500 MB (torch CPU version). GPU version larger if needed.

## Step 2: Generate Training Data

The AI model requires training on labeled forensic artifacts. You have two options:

### Option A: Use Synthetic Data (Testing)

```python
from aegis.ai_risk_engine.utils import create_synthetic_training_data

training_data = create_synthetic_training_data(num_samples=1000)
```

### Option B: Use Real Artifacts (Production)

Collect labeled artifacts from Phase 4/5:

```python
import json

# Load your forensic artifacts with ground truth labels
with open("forensic_artifacts.jsonl") as f:
    training_data = [json.loads(line) for line in f]

# Ensure each artifact has a "label" field:
# 0 = Normal, 1 = Suspicious, 2 = Critical
```

**Data Format Requirements**:
- Minimum 500 samples (1000+ recommended)
- Label field: 0, 1, or 2
- Balanced classes (or use class weights in training)

## Step 3: Train the Model

```python
from aegis.ai_risk_engine.trainer import train_risk_model

results = train_risk_model(
    training_data=training_data,
    output_dir="models/risk_models",
    num_epochs=20,
)

print(f"Training complete:")
print(f"  Best val loss: {results['best_val_loss']:.4f}")
print(f"  Epochs: {results['epochs_trained']}")
```

**Output Files**:
- `models/risk_models/best_model.pt` — Trained model weights
- `models/risk_models/encoder.pkl` — Feature encoder
- `models/risk_models/training_results.json` — Training metadata

**Training Time**: ~2-5 minutes on CPU for 1000 samples

## Step 4: Test Inference

Before integrating, test the model alone:

```python
from aegis.ai_risk_engine.integration import DecisionEngineAIBridge

# Load model
bridge = DecisionEngineAIBridge.from_checkpoint(
    model_path="models/risk_models/best_model.pt",
    encoder_path="models/risk_models/encoder.pkl",
    device="cpu",
    fusion_weight=0.25,
)

# Test on single artifact
test_artifact = {...}  # Your artifact structure
score = bridge.score_single(test_artifact)
print(f"Risk Score: {score['ai_risk_score']}")
print(f"Threat Level: {score['ai_threat_level']}")

# Test on batch
artifacts = [...]
enhanced = bridge.score_artifacts(artifacts)
```

## Step 5: Integrate into Decision Engine

### Option A: Simple Score Injection

Add AI scores to artifacts without fusing:

```python
# In decision_engine.py or risk_engine.py

from aegis.ai_risk_engine.integration import DecisionEngineAIBridge

class DecisionEngine:
    def __init__(self, config):
        # ... existing code ...
        
        # Load AI bridge during initialization
        self.ai_bridge = DecisionEngineAIBridge.from_checkpoint(
            model_path=config.get("ai_model_path"),
            encoder_path=config.get("ai_encoder_path"),
            device="cpu",
        )
    
    def process_event(self, artifact):
        """Process event with AI scoring."""
        
        # Traditional scoring (existing)
        traditional_result = self.traditional_risk_score(artifact)
        
        # AI scoring (NEW)
        ai_scores = self.ai_bridge.score_single(artifact)
        
        # Inject AI fields into result
        result = traditional_result.copy()
        result.update(ai_scores)
        
        return result
```

### Option B: Weighted Fusion

Combine traditional and AI scores:

```python
def process_event_with_fusion(self, artifact):
    """Process with score fusion."""
    
    # Get both scores
    traditional_score = self.get_traditional_score(artifact)
    ai_result = self.ai_bridge.score_single(artifact)
    
    # Fuse with weights: 70% traditional, 30% AI
    fused_score = self.ai_bridge.fuse_scores(
        [traditional_score],
        [ai_result['ai_risk_score']]
    )[0]
    
    return {
        "traditional_score": traditional_score,
        "ai_score": ai_result['ai_risk_score'],
        "fused_score": fused_score,
        "ai_threat_level": ai_result['ai_threat_level'],
        "ai_confidence": ai_result['ai_confidence'],
    }
```

### Option C: Batch Processing

For bulk analysis (forensic triage):

```python
def batch_process(self, artifacts: List[Dict]):
    """Process multiple artifacts efficiently."""
    
    # All-in-one: Score all at once
    enhanced_artifacts = self.ai_bridge.score_artifacts(artifacts)
    
    # Enhanced artifacts now contain:
    # - ai_risk_score
    # - ai_threat_level
    # - ai_confidence
    # - ai_class
    # - ai_probabilities
    
    return enhanced_artifacts
```

## Step 6: Update Configuration

Add AI model paths to your config:

```yaml
# config.yaml

# Phase 7: Risk Fusion Engine
risk_fusion:
  traditional_enabled: true
  ai_enabled: true
  
  # AI Risk Engine paths
  ai_model_path: "models/risk_models/best_model.pt"
  ai_encoder_path: "models/risk_models/encoder.pkl"
  
  # Fusion settings
  fusion_weight_ai: 0.25  # 25% AI, 75% traditional
  device: "cpu"           # or "cuda" for GPU
```

```python
# config.py

from pathlib import Path

AI_MODEL_PATH = Path("models/risk_models/best_model.pt")
AI_ENCODER_PATH = Path("models/risk_models/encoder.pkl")
AI_FUSION_WEIGHT = 0.25
AI_DEVICE = "cpu"
```

## Step 7: Update Decision Engine Main

Modify the main loop to use AI:

```python
# decision_engine.py or main.py

def process_events_with_ai(events: List[Dict]):
    """Enhanced event processing pipeline."""
    
    engine = create_engine()  # Your existing init
    
    # Process through all phases (1-6)
    # ...
    
    # Phase 7: Risk Fusion with AI
    try:
        enhanced_events = engine.ai_bridge.score_artifacts(events)
        logger.info(f"Enhanced {len(enhanced_events)} events with AI scores")
    except Exception as e:
        logger.error(f"AI scoring failed: {e}. Falling back to traditional.")
        enhanced_events = events
    
    return enhanced_events
```

## Step 8: Monitoring & Validation

### Check Model Performance

```python
from aegis.ai_risk_engine.utils import compute_metrics
import numpy as np

# On validation set
predictions = model.predict(val_data)
ground_truth = val_labels

metrics = compute_metrics(predictions, ground_truth)
print(f"Accuracy: {metrics['accuracy']:.3f}")
print(f"F1 Score: {metrics['f1_weighted']:.3f}")
```

### Monitor Inference Stats

```python
from aegis.ai_risk_engine.utils import print_inference_summary

results = [...]  # From inference
print_inference_summary(results)

# Output:
# Total artifacts analyzed: 1000
# Score range: 5 - 98
# Average score: 45.2
# Average confidence: 0.87
# Threat distribution: {'LOW': 600, 'MEDIUM': 300, 'HIGH': 75, 'CRITICAL': 25}
```

### Check Inference Speed

```python
import time

start = time.time()
enhanced = bridge.score_artifacts(artifacts)
elapsed = time.time() - start

throughput = len(artifacts) / elapsed
print(f"Processed {len(artifacts)} in {elapsed:.2f}s ({throughput:.0f} artifacts/s)")
```

## Step 9: Retraining Pipeline

As you collect more artifacts, retrain the model:

```python
from aegis.ai_risk_engine.trainer import train_risk_model

# Quarterly retraining
def schedule_retraining():
    # Collect new labeled artifacts
    new_data = load_labeled_artifacts("new_findings/")
    old_data = load_labeled_artifacts("training_data/")
    
    combined = old_data + new_data
    
    # Retrain
    results = train_risk_model(
        training_data=combined,
        output_dir="models/risk_models_v2",
        num_epochs=20,
    )
    
    # Validate improvement
    if results has better metrics:
        backup_old_model()
        deploy_new_model()
```

## Complete Integration Example

Full working example with all components:

```python
"""
enhanced_decision_engine.py — AEGIS Decision Engine with AI Risk Scoring
"""

import json
import logging
from typing import Dict, List, Any
from pathlib import Path

from aegis.decision_engine import DecisionEngine, create_engine
from aegis.ai_risk_engine.integration import DecisionEngineAIBridge

logger = logging.getLogger("aegis.enhanced_decision_engine")


class EnhancedDecisionEngine(DecisionEngine):
    """Decision Engine augmented with Deep Learning risk scoring."""
    
    def __init__(self, config_path: str = "config.yaml"):
        super().__init__(config_path)
        
        # Initialize AI Risk Bridge
        self.ai_bridge = DecisionEngineAIBridge.from_checkpoint(
            model_path="models/risk_models/best_model.pt",
            encoder_path="models/risk_models/encoder.pkl",
            device="cpu",
            fusion_weight=0.25,
        )
        
        logger.info("AI Risk Bridge initialized")
    
    def process_artifacts(self, artifacts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Process artifacts with traditional + AI scoring."""
        
        # 1. Traditional scoring
        results = super().process_artifacts(artifacts)
        
        # 2. AI scoring
        try:
            ai_scores = self.ai_bridge.score_artifacts(artifacts)
            
            # 3. Combine
            enhanced = []
            for result, ai_score in zip(results, ai_scores):
                result["ai_risk_score"] = ai_score["ai_risk_score"]
                result["ai_threat_level"] = ai_score["ai_threat_level"]
                result["ai_confidence"] = ai_score["ai_confidence"]
                
                # Optional: Fuse scores
                if "risk_score" in result:
                    fused = self.ai_bridge.fuse_scores(
                        [result["risk_score"]],
                        [result["ai_risk_score"]]
                    )[0]
                    result["fused_risk_score"] = fused
                
                enhanced.append(result)
            
            logger.info(f"Enhanced {len(enhanced)} artifacts with AI scores")
            return enhanced
            
        except Exception as e:
            logger.error(f"AI scoring failed: {e}. Returning original results.", exc_info=True)
            return results


# Usage
if __name__ == "__main__":
    # Initialize enhanced engine
    engine = EnhancedDecisionEngine()
    
    # Load artifacts from Phase 4/5
    with open("phase4_5_output.json") as f:
        artifacts = json.load(f)
    
    # Process with AI
    enhanced_artifacts = engine.process_artifacts(artifacts)
    
    # Save results
    with open("phase7_output.json", "w") as f:
        json.dump(enhanced_artifacts, f, indent=2)
    
    print(f"Processed {len(enhanced_artifacts)} artifacts")
    print("Phase 7 Risk Fusion complete with AI scoring")
```

## Troubleshooting Integration

### Issue: Model fails to load

```python
# Check paths exist
from pathlib import Path
assert Path("models/risk_models/best_model.pt").exists(), "Model file not found"
assert Path("models/risk_models/encoder.pkl").exists(), "Encoder file not found"

# Try loading manually
try:
    bridge = DecisionEngineAIBridge.from_checkpoint(...)
except Exception as e:
    print(f"Load failed: {e}")
    # Re-train model
```

### Issue: Inference is slow

```python
# Use batch processing instead of single-artifact loops
# ❌ SLOW
for artifact in artifacts:
    score = bridge.score_single(artifact)

# ✓ FAST
scores = bridge.score_artifacts(artifacts, batch_size=64)
```

### Issue: Memory issues

```python
# Reduce batch size or use CPU
bridge = DecisionEngineAIBridge.from_checkpoint(
    ...,
    device="cpu",  # Instead of GPU
)
```

## Performance Expectations

| Metric | Value |
|--------|-------|
| Model Size | 0.6-2.0 MB |
| Training Time | 2-5 min (1000 samples) |
| Inference Speed | 40-460 artifacts/s |
| Memory per Model | ~50-200 MB |
| CPU Usage | Low (<30%) |

## Best Practices

1. **Always validate** scores on test set before deployment
2. **Monitor predictions** in production for drift
3. **Retrain quarterly** with new labeled data
4. **Use fusion** (70-30) rather than full replacement
5. **Log everything** for audit trails
6. **Have fallback** to traditional scoring if AI fails

## Security Considerations

- Model files stored securely (access control)
- Input validation (check artifact structure)
- Sanitize paths (prevent directory traversal)
- Version control models and encoders
- Log all predictions for compliance

## Next Steps

1. ✅ Install dependencies (`pip install -r requirements.txt`)
2. ✅ Generate/collect training data
3. ✅ Train model (`python -m aegis.ai_risk_engine.trainer`)
4. ✅ Test inference
5. ✅ Integrate into Decision Engine
6. ✅ Deploy and monitor
7. ✅ Retrain periodically

## Support & Documentation

- **Main README**: `aegis/ai_risk_engine/README.md`
- **Example Code**: `aegis/ai_risk_engine/example.py`
- **API Docs**: Check docstrings in each module
- **Questions**: Refer to AEGIS team

---

**Last Updated**: April 2024
