"""
train_sequence_models.py  Train AEGIS XDR on BOTS v3 Data
===============================================================

Capabilities:
  1. Load BOTS v3 data
  2. Build behavioral sequences
  3. Train LSTM/GRU/Transformer
  4. Evaluate model
  5. Save best model

Usage:
    python train_sequence_models.py --model lstm
    python train_sequence_models.py --model transformer --device cuda
    python train_sequence_models.py --model gru --epochs 30
"""

import json
import logging
import argparse
import sys
import time
from pathlib import Path
from datetime import datetime

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, random_split

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(levelname)-8s | %(message)s'
)
logger = logging.getLogger(__name__)

# Import AEGIS modules
try:
    from aegis.ai_risk_engine.sequence_models import (
        LSTMRiskSequenceEncoder,
        GRURiskSequenceEncoder,
        TransformerRiskSequenceEncoder,
        count_parameters,
    )
    from aegis.ai_risk_engine.sequence_dataset import (
        BehavioralSequenceBuilder,
        BehavioralSequenceDataset,
        SequenceAugmentor,
        collate_sequences,
    )
    from aegis.ai_risk_engine.sequence_trainer import (
        SequenceModelTrainer,
        compute_class_weights,
    )
except ImportError as e:
    logger.error(f"[ERR] Import error: {e}")
    sys.exit(1)


class TrainConfig:
    """Training Configuration."""
    
    # Data
    data_file = 'botsv3_clean.json'   # use rebuilt clean dataset
    max_seq_length = 50
    min_seq_length = 5
    grouping_mode = 'by_host'         # each host = one session chunk
    
    # Features
    categorical_fields = [
        'event_id', 'process_name', 'operation', 'file_type', 'registry_hive'
    ]
    numeric_fields = [
        'frequency_count', 'process_parent_id', 'network_port', 'file_size',
        'time_delta', 'is_suspicious_ip', 'is_cmd_shell', 'mitre_risk'
    ]
    
    embedding_dims = {
        'event_id': 16,
        'process_name': 32,
        'operation': 16,
        'file_type': 12,
        'registry_hive': 16,
    }
    
    num_classes = 3
    
    # Training
    batch_size = 32
    learning_rate = 1e-3
    weight_decay = 1e-5
    num_epochs = 50
    early_stopping_patience = 10
    
    # Paths
    checkpoint_dir = './checkpoints'
    models_dir = './models'


def print_header(text):
    """Print header."""
    print("\n" + "="*70)
    print(f"  {text}")
    print("="*70 + "\n")


def load_data(data_file):
    """Load data from JSON."""
    logger.info(f"[DIR] Loading data from: {data_file}")
    
    if not Path(data_file).exists():
        logger.error(f"[ERR] File not found: {data_file}")
        sys.exit(1)
    
    with open(data_file, 'r') as f:
        data = json.load(f)
    
    if isinstance(data, dict) and 'events' in data:
        events = data['events']
    elif isinstance(data, list):
        events = data
    else:
        logger.error(f"[ERR] Invalid data format")
        sys.exit(1)
    
    logger.info(f"[OK] Loaded {len(events):,} events")
    return events


def build_sequences(events, config):
    """Build behavioral sequences from events with Data Augmentation."""
    logger.info(" Building behavioral sequences (+ Data Augmentation)...")

    # Enable augmentation to reduce overfitting on forensic logs
    augmentor = SequenceAugmentor(
        jitter_prob=0.5,     # 50 % chance to jitter time_delta per sequence
        shuffle_prob=0.4,    # 40 % chance for local window shuffle
        noise_prob=0.5,      # 50 % chance to inject Gaussian noise
        noise_std=0.01,      # low amplitude — preserves signal fidelity
        shuffle_window=3,    # shuffle up to 3 consecutive events locally
    )

    builder = BehavioralSequenceBuilder(
        categorical_fields=config.categorical_fields,
        numeric_fields=config.numeric_fields,
        max_sequence_length=config.max_seq_length,
        min_sequence_length=config.min_seq_length,
        grouping_mode=config.grouping_mode,
        augmentor=augmentor,
    )
    
    sequences = builder.build_sequences(events)
    logger.info(f"[OK] Built {len(sequences):,} sequences")
    
    # Display class distribution
    labels = [seq.label for seq in sequences]
    unique, counts = np.unique(labels, return_counts=True)
    
    logger.info(" Class distribution:")
    class_names = ['Normal', 'Suspicious', 'Critical']
    for label, count in zip(unique, counts):
        pct = 100 * count / len(labels)
        name = class_names[label] if label < len(class_names) else f"Class {label}"
        logger.info(f"   {name:12} ({label}): {count:6,} ({pct:5.1f}%)")
    
    return sequences, builder


def create_dataloaders(sequences, config, device):
    """Create DataLoaders."""
    logger.info("[PKG] Creating DataLoaders...")
    
    dataset = BehavioralSequenceDataset(
        sequences,
        max_sequence_length=config.max_seq_length,
        device=device,
    )
    
    # Split: 70% Train, 15% Val, 15% Test
    # Stratified split using sklearn and Subset
    from sklearn.model_selection import train_test_split
    from torch.utils.data import Subset
    
    labels = [seq.label for seq in dataset.sequences]
    indices = list(range(len(dataset)))
    
    train_idx, temp_idx, _, temp_labels = train_test_split(
        indices, labels, test_size=0.3, stratify=labels, random_state=42
    )
    
    val_idx, test_idx = train_test_split(
        temp_idx, test_size=0.5, stratify=temp_labels, random_state=42
    )
    
    train_data = Subset(dataset, train_idx)
    val_data = Subset(dataset, val_idx)
    test_data = Subset(dataset, test_idx)
    
    train_loader = DataLoader(
        train_data,
        batch_size=config.batch_size,
        shuffle=True,
        collate_fn=collate_sequences,
    )
    
    val_loader = DataLoader(
        val_data,
        batch_size=config.batch_size,
        shuffle=False,
        collate_fn=collate_sequences,
    )
    
    test_loader = DataLoader(
        test_data,
        batch_size=config.batch_size,
        shuffle=False,
        collate_fn=collate_sequences,
    )
    
    logger.info(f"[OK] DataLoaders created:")
    logger.info(f"   Train: {len(train_data):6,} samples")
    logger.info(f"   Val:  {len(val_data):6,} samples")
    logger.info(f"   Test: {len(test_data):6,} samples")
    
    return train_loader, val_loader, test_loader


def create_model(model_type, vocab_sizes, config, device):
    """Create model."""
    logger.info(f"[BRAIN] Creating {model_type.upper()} model...")
    
    num_numeric = len(config.numeric_fields)
    
    if model_type.lower() == 'lstm':
        model = LSTMRiskSequenceEncoder(
            vocab_sizes=vocab_sizes,
            embedding_dims=config.embedding_dims,
            num_numeric_features=num_numeric,
            lstm_hidden_size=64,     # ↓ reduced from 128 — less overfitting on small datasets
            num_lstm_layers=1,       # ↓ reduced from 2 — single layer is faster + regularised
            num_classes=config.num_classes,
            dropout_rate=0.5,        # ↑ increased from 0.3 for stronger regularisation
            use_attention=True,
            use_bidirectional=True,
        )
        logger.info("   Model: Bidirectional LSTM + Attention (compact: hidden=64, layers=1, dropout=0.5)")
    
    elif model_type.lower() == 'gru':
        model = GRURiskSequenceEncoder(
            vocab_sizes=vocab_sizes,
            embedding_dims=config.embedding_dims,
            num_numeric_features=num_numeric,
            gru_hidden_size=128,
            num_gru_layers=2,
            num_classes=config.num_classes,
            dropout_rate=0.3,
            use_bidirectional=True,
        )
        logger.info("   Model: Bidirectional GRU")
    
    elif model_type.lower() == 'transformer':
        model = TransformerRiskSequenceEncoder(
            vocab_sizes=vocab_sizes,
            embedding_dims=config.embedding_dims,
            num_numeric_features=num_numeric,
            d_model=128,
            num_heads=8,
            num_layers=4,
            feedforward_dim=256,
            num_classes=config.num_classes,
            dropout_rate=0.3,
            max_seq_length=config.max_seq_length,
        )
        logger.info("   Model: Transformer (8 heads, 4 layers)")
    
    else:
        raise ValueError(f"[ERR] Unknown model type: {model_type}")
    
    model = model.to(device)
    n_params = count_parameters(model)
    logger.info(f"[OK] Model created: {n_params:,} parameters")
    
    return model


def main(args):
    """Main program."""
    
    print_header("[LAUNCH] Training AEGIS XDR on BOTS v3")
    
    # Setup
    device = 'cuda' if torch.cuda.is_available() and args.device == 'cuda' else 'cpu'
    logger.info(f"[PIN] Device: {device}")
    
    if device == 'cuda':
        logger.info(f"   GPU: {torch.cuda.get_device_name(0)}")
        logger.info(f"   VRAM: {torch.cuda.get_device_properties(0).total_memory / 1e9:.1f} GB")
    
    config = TrainConfig()
    config.batch_size = args.batch_size
    config.num_epochs = args.epochs
    config.learning_rate = args.learning_rate
    
    # Create directories
    Path(config.checkpoint_dir).mkdir(parents=True, exist_ok=True)
    Path(config.models_dir).mkdir(parents=True, exist_ok=True)
    
    # 1. Load data
    logger.info("")
    events = load_data(args.data_file or config.data_file)
    
    # 2. Build sequences
    logger.info("")
    sequences, builder = build_sequences(events, config)
    
    # 3. Create DataLoaders
    logger.info("")
    train_loader, val_loader, test_loader = create_dataloaders(
        sequences, config, device
    )
    
    # 4. Create model
    logger.info("")
    model = create_model(
        args.model,
        builder.vocab_sizes,
        config,
        device,
    )
    
    # 5. Compute class weights
    labels = [seq.label for seq in sequences]
    class_weights = compute_class_weights(labels, config.num_classes)
    
    # 6. Initialize trainer
    logger.info("\n[GEAR]  Initializing trainer...")
    trainer = SequenceModelTrainer(
        model=model,
        device=device,
        learning_rate=config.learning_rate,
        weight_decay=config.weight_decay,
        use_focal_loss=True,
        class_weights=class_weights,
        gradient_clip=1.0,
    )
    logger.info("[OK] Trainer initialized (Focal Loss for imbalance)")
    
    # 7. Training
    print_header("[TARGET] Starting Training")
    
    start_time = time.time()
    
    history = trainer.train(
        train_loader=train_loader,
        val_loader=val_loader,
        num_epochs=config.num_epochs,
        early_stopping_patience=config.early_stopping_patience,
        checkpoint_dir=config.checkpoint_dir,
    )
    
    elapsed = time.time() - start_time
    
    print_header("[OK] Training Completed")
    
    # 8. Save Model
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    model_name = f"{args.model}_botsv3_{timestamp}.pt"
    model_path = Path(config.models_dir) / model_name
    
    torch.save(model.state_dict(), model_path)
    logger.info(f"\n[SAVE] Model saved: {model_path}")
    
    # 9. Summary
    print_header("[CHART] Training Summary")
    
    print(f"Model:               {args.model.upper()}")
    print(f"Best epoch:          {history['best_epoch'] + 1}")
    print(f"Best F1-Score:       {history['best_val_f1']:.4f}")
    print(f"Total Epochs:        {len(history['train_loss'])}")
    print(f"Training Time:       {elapsed/60:.1f} mins")
    print(f"Model Size:          {model_path.stat().st_size / 1024 / 1024:.2f} MB")
    print(f"Device:              {device}")
    print(f"Learning Rate:       {config.learning_rate}")
    print(f"Batch Size:          {config.batch_size}")
    
    print("\n" + "="*70 + "\n")
    
    logger.info("[DONE] Training completed successfully!")
    logger.info(f"[DIR] Model saved at: {model_path}")
    
    return model_path


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Train AEGIS XDR models on BOTS v3 data',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Usage examples:
  python train_sequence_models.py --model lstm
  python train_sequence_models.py --model transformer --epochs 30
  python train_sequence_models.py --model gru --batch-size 16 --device cuda
        """
    )
    
    parser.add_argument(
        '--model',
        choices=['lstm', 'gru', 'transformer'],
        default='lstm',
        help='Model type (default: lstm)',
    )
    
    parser.add_argument(
        '--epochs',
        type=int,
        default=50,
        help='Number of epochs (default: 50)',
    )
    
    parser.add_argument(
        '--batch-size',
        type=int,
        default=32,
        help='Batch size (default: 32)',
    )
    
    parser.add_argument(
        '--learning-rate',
        type=float,
        default=1e-3,
        help='Learning rate (default: 0.001)',
    )
    
    parser.add_argument(
        '--device',
        choices=['cuda', 'cpu'],
        default='cuda',
        help='Device (default: cuda)',
    )
    
    parser.add_argument(
        '--data-file',
        type=str,
        help='Path to JSON data file',
    )
    
    args = parser.parse_args()
    
    try:
        model_path = main(args)
        print(f"[OK] Saved model: {model_path}\n")
    except Exception as e:
        logger.error(f"[ERR] An error occurred: {e}", exc_info=True)
        sys.exit(1)
