"""
example.py — AI Risk Engine Complete Example
===========================================
Comprehensive demonstrationof the Deep Learning Risk Scoring Engine.
Shows:
1. Creating synthetic training data
2. Training the model
3. Running inference
4. Integrating with Phase 7 Decision Engine
"""

import logging
import json
from pathlib import Path
from typing import List, Dict, Any

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("aegis.ai_risk_engine.example")


def print_header(text: str) -> None:
    """Print a formatted header."""
    print("\n" + "="*70)
    print(f"  {text}")
    print("="*70)


def example_1_create_synthetic_data():
    """Example 1: Create synthetic training data."""
    print_header("Example 1: Creating Synthetic Training Data")
    
    from aegis.ai_risk_engine.utils import create_synthetic_training_data
    
    # Generate synthetic artifacts (Phase 4/5 JSON format)
    training_data = create_synthetic_training_data(num_samples=500, num_classes=3)
    
    print(f"\nGenerated {len(training_data)} synthetic artifacts")
    print("\nSample artifact structure:")
    print(json.dumps(training_data[0], indent=2, default=str))
    
    return training_data


def example_2_train_model(training_data: List[Dict[str, Any]]):
    """Example 2: Train the risk scoring model."""
    print_header("Example 2: Training Risk Scoring Model")
    
    from aegis.ai_risk_engine.trainer import train_risk_model
    
    output_dir = "models/risk_models"
    
    results = train_risk_model(
        training_data=training_data,
        output_dir=output_dir,
        num_epochs=10,
    )
    
    print(f"\nTraining completed:")
    print(f"  Epochs trained: {results['epochs_trained']}")
    print(f"  Best validation loss: {results['best_val_loss']:.4f}")
    print(f"\nSaved artifacts:")
    print(f"  Model: {output_dir}/best_model.pt")
    print(f"  Encoder: {output_dir}/encoder.pkl")
    print(f"  Results: {output_dir}/training_results.json")
    
    return output_dir


def example_3_load_and_infer(output_dir: str):
    """Example 3: Load model and run inference."""
    print_header("Example 3: Loading Model and Running Inference")
    
    from aegis.ai_risk_engine.integration import DecisionEngineAIBridge
    from aegis.ai_risk_engine.utils import create_synthetic_training_data
    
    output_dir = Path(output_dir)
    
    # Load model from checkpoint
    print("\nLoading model from checkpoint...")
    bridge = DecisionEngineAIBridge.from_checkpoint(
        model_path=output_dir / "best_model.pt",
        encoder_path=output_dir / "encoder.pkl",
        device="cpu",
        fusion_weight=0.25,
    )
    
    # Generate test artifacts
    test_data = create_synthetic_training_data(num_samples=5, num_classes=3)
    
    print(f"\nScoring {len(test_data)} test artifacts...")
    scores = bridge.score_artifacts(test_data)
    
    print("\nInference Results:")
    print("-" * 70)
    for i, (artifact, score) in enumerate(zip(test_data, scores)):
        print(f"\n[{i+1}] Artifact ID: {score.get('ai_timestamp', 'N/A')}")
        print(f"    Risk Score: {score['ai_risk_score']}/100")
        print(f"    Threat Level: {score['ai_threat_level']}")
        print(f"    Confidence: {score['ai_confidence']:.3f}")
        print(f"    Classification: {score['ai_class']}")
        print(f"    Probabilities: {score['ai_probabilities']}")
    
    # Print summary
    print("\n" + "-" * 70)
    print("Summary Statistics:")
    scores_list = [s['ai_risk_score'] for s in scores]
    print(f"  Average score: {sum(scores_list)/len(scores_list):.1f}")
    print(f"  Min/Max: {min(scores_list)}/{max(scores_list)}")
    threat_distribution = {}
    for s in scores:
        level = s['ai_threat_level']
        threat_distribution[level] = threat_distribution.get(level, 0) + 1
    print(f"  Threat distribution: {threat_distribution}")


def example_4_batch_inference(output_dir: str):
    """Example 4: Batch inference and updating artifacts."""
    print_header("Example 4: Batch Inference and Artifact Updates")
    
    from aegis.ai_risk_engine.integration import DecisionEngineAIBridge
    from aegis.ai_risk_engine.utils import create_synthetic_training_data
    
    output_dir = Path(output_dir)
    
    # Load bridge
    bridge = DecisionEngineAIBridge.from_checkpoint(
        model_path=output_dir / "best_model.pt",
        encoder_path=output_dir / "encoder.pkl",
        device="cpu",
    )
    
    # Simulate Phase 4/5 artifacts coming from the analysis pipeline
    print_header("Phase 4/5: Forensic Analysis Artifacts")
    
    phase4_5_artifacts = [
        {
            "artifact_id": f"evt_{i:04d}",
            "event_log": {
                "event_id": 4688,
                "count": 10,
            },
            "process": {
                "name": "svchost.exe",
                "access_level": "system",
                "parent_pid": 1000,
            },
            "network": {"port": 443},
            "file": {"type": "exe", "size": 1024000},
            "registry": {"hive": "HKLM"},
            "mitre_ttps": [{"technique": "T1021"}],
            "time_delta_seconds": 3600.0,
            "label": None,  # No ground truth in inference mode
        }
        for i in range(3)
    ]
    
    print(f"Input artifacts: {len(phase4_5_artifacts)}")
    
    # Run inference (Phase 7)
    print_header("Phase 7: AI Risk Fusion Engine")
    
    enhanced_artifacts = bridge.score_artifacts(phase4_5_artifacts)
    
    print(f"\nEnhanced {len(enhanced_artifacts)} artifacts with AI risk scores:\n")
    
    for artifact in enhanced_artifacts:
        print(f"Artifact: {artifact.get('artifact_id', 'N/A')}")
        print(f"  AI Risk Score: {artifact['ai_risk_score']}")
        print(f"  Threat Level: {artifact['ai_threat_level']}")
        print(f"  Confidence: {artifact['ai_confidence']:.3f}")
        print()
    
    # Save results
    output_file = "inference_results.json"
    with open(output_file, "w") as f:
        json.dump([
            {
                "artifact_id": a.get("artifact_id"),
                "ai_risk_score": a["ai_risk_score"],
                "ai_threat_level": a["ai_threat_level"],
                "ai_confidence": round(a["ai_confidence"], 3),
                "ai_class": a["ai_class"],
            }
            for a in enhanced_artifacts
        ], f, indent=2)
    
    print(f"Results saved to {output_file}")


def example_5_fusion_with_traditional(output_dir: str):
    """Example 5: Fusing AI and traditional risk scores."""
    print_header("Example 5: Fusing AI with Traditional Risk Scores")
    
    from aegis.ai_risk_engine.integration import DecisionEngineAIBridge
    
    output_dir = Path(output_dir)
    
    bridge = DecisionEngineAIBridge.from_checkpoint(
        model_path=output_dir / "best_model.pt",
        encoder_path=output_dir / "encoder.pkl",
        fusion_weight=0.30,  # 30% weight to AI, 70% to traditional
    )
    
    # Simulated traditional risk scores from Phase 7 traditional engine
    traditional_scores = [25, 45, 68, 85]
    ai_scores = [35, 60, 55, 92]
    
    fused_scores = bridge.fuse_scores(traditional_scores, ai_scores)
    
    print("\nScore Fusion Comparison (Traditional vs AI vs Fused):")
    print("-" * 70)
    print(f"{'Traditional':>12} {'AI':>12} {'Fused (30% AI)':>15}")
    print("-" * 70)
    
    for trad, ai, fused in zip(traditional_scores, ai_scores, fused_scores):
        print(f"{trad:>12} {ai:>12} {fused:>15}")
    
    print("\nFusion Formula: fused = 0.70 * traditional + 0.30 * ai")


def example_6_integration_pattern():
    """Example 6: Show how to integrate with Decision Engine."""
    print_header("Example 6: Integration Pattern with Decision Engine")
    
    code = '''
# In your decision_engine.py or risk_engine.py:

from aegis.ai_risk_engine.integration import DecisionEngineAIBridge

class EnhancedDecisionEngine:
    """Risk Fusion Engine with Deep Learning scoring."""
    
    def __init__(self, config: Dict):
        # ... existing initialization ...
        
        # Initialize AI Risk Bridge
        self.ai_bridge = DecisionEngineAIBridge.from_checkpoint(
            model_path="models/risk_models/best_model.pt",
            encoder_path="models/risk_models/encoder.pkl",
            device="cpu",
            fusion_weight=0.25,  # 25% AI, 75% traditional
        )
    
    def process_event(self, artifact: Dict[str, Any]) -> Dict[str, Any]:
        """Process event with AI scoring."""
        
        # 1. Traditional risk scoring (existing logic)
        traditional_score = self.traditional_risk_score(artifact)
        
        # 2. AI risk scoring
        ai_result = self.ai_bridge.score_single(artifact)
        
        # 3. Manually fuse if desired
        fused_score = self.ai_bridge.fuse_scores(
            [traditional_score],
            [ai_result['ai_risk_score']]
        )[0]
        
        # 4. Update artifact
        artifact.update({
            "traditional_score": traditional_score,
            "ai_risk_score": ai_result["ai_risk_score"],
            "ai_threat_level": ai_result["ai_threat_level"],
            "fused_risk_score": fused_score,
        })
        
        return artifact
    
    def batch_process(self, artifacts: List[Dict]) -> List[Dict]:
        """Process multiple artifacts with AI scoring."""
        return self.ai_bridge.score_artifacts(artifacts)
    '''
    
    print("\nIntegration Code Pattern:")
    print("-" * 70)
    print(code)


def main():
    """Run all examples."""
    
    # Suppress verbose preprocessing warnings for cleaner output
    import logging
    logging.getLogger('aegis.ai_risk_engine.preprocessor').setLevel(logging.ERROR)
    
    print("\n" + "="*70)
    print("  AEGIS AI RISK ENGINE — COMPREHENSIVE EXAMPLE")
    print("="*70)
    print("\nThis example demonstrates the complete Deep Learning Risk Scoring")
    print("Pipeline for AEGIS Phase 7 (Risk Fusion Engine)")
    print("\nPhases:")
    print("  Phase 1: Generate synthetic training data")
    print("  Phase 2: Train neural network model")
    print("  Phase 3: Load model and run inference")
    print("  Phase 4: Batch processing and artifact updates")
    print("  Phase 5: Fusing AI with traditional scores")
    print("  Phase 6: Integration patterns with Decision Engine")
    
    try:
        # Run examples
        training_data = example_1_create_synthetic_data()
        output_dir = example_2_train_model(training_data)
        example_3_load_and_infer(output_dir)
        example_4_batch_inference(output_dir)
        example_5_fusion_with_traditional(output_dir)
        example_6_integration_pattern()
        
        print_header("All Examples Completed Successfully!")
        print("\nNext Steps:")
        print("1. Train on real AEGIS Phase 4/5 artifacts")
        print("2. Save model checkpoint")
        print("3. Integrate into DecisionEngine using DecisionEngineAIBridge")
        print("4. Monitor performance and retrain as needed")
        
    except Exception as e:
        logger.error(f"Example failed: {e}", exc_info=True)
        raise


if __name__ == "__main__":
    main()
