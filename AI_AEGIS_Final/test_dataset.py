#!/usr/bin/env python3
from dataset_manager import DatasetManager
from config import CFG
import logging

logging.basicConfig(level=logging.INFO)

dm = DatasetManager(CFG)
dm.load_primary()
df = dm.to_dataframe(drop_unknown=True)

print(f'\nDataset shape: {df.shape}')
print(f'Unique labels: {sorted(df["label"].unique())}')
print(f'Label distribution:')
print(df['label'].value_counts())
