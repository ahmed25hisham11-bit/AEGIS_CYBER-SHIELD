"""
stream_processor.py — Stream processing for large log files.

Processes logs incrementally to avoid memory explosion.
Supports both batch and real-time streaming modes.
"""

import logging
import threading
import queue
from collections import deque
from datetime import datetime, timezone
from typing import Callable, Generator, Iterator, List, Optional
from pathlib import Path

from core.log_loader import load_logs, _parse_file
from core.normalizer import normalize
from core.feature_extractor import extract_features
from core.indicator_engine import features_to_indicators, Indicator
from core.indicator_store import IndicatorStore

logger = logging.getLogger(__name__)


class StreamProcessor:
    """
    Processes logs in streaming fashion to handle large datasets without
    loading everything into memory at once.
    
    Features:
    - Incremental processing with configurable batch size
    - Real-time mode with callback support
    - Memory-efficient sliding window
    - Error recovery for corrupted logs
    """
    
    def __init__(
        self,
        batch_size: int = 1000,
        window_size: int = 10000,
        real_time: bool = False,
    ):
        """
        Args:
            batch_size: Number of logs to process before flushing indicators
            window_size: Maximum indicators to keep in memory window
            real_time: If True, process logs as they arrive (for live feeds)
        """
        self.batch_size = batch_size
        self.window_size = window_size
        self.real_time = real_time
        self.store = IndicatorStore()
        self._processed_count = 0
        self._error_count = 0
        self._lock = threading.Lock()
        
    def process_file_stream(
        self,
        file_path: Path,
        on_batch: Optional[Callable[[List[Indicator]], None]] = None,
    ) -> Generator[List[Indicator], None, None]:
        """
        Process a single file as a stream, yielding batches of indicators.
        
        Args:
            file_path: Path to log file
            on_batch: Optional callback called with each batch
            
        Yields:
            List of Indicator objects for each batch
        """
        batch: List[Indicator] = []
        
        try:
            for raw_entry in _parse_file(file_path):
                try:
                    event = normalize(raw_entry)
                    if not event:
                        continue
                        
                    features = extract_features(event)
                    indicators = features_to_indicators(features)
                    
                    for ind in indicators:
                        batch.append(ind)
                        self.store.add(ind)
                        self._processed_count += 1
                        
                        # Yield batch when size reached
                        if len(batch) >= self.batch_size:
                            if on_batch:
                                on_batch(batch)
                            yield batch
                            batch = []
                            
                except Exception as e:
                    self._error_count += 1
                    logger.warning(
                        f"Error processing log entry from {file_path.name}: {e}",
                        exc_info=False
                    )
                    continue
                    
        except Exception as e:
            logger.error(f"Fatal error processing {file_path.name}: {e}")
            raise
            
        # Yield remaining batch
        if batch:
            if on_batch:
                on_batch(batch)
            yield batch
            
    def process_directory_stream(
        self,
        log_dir: str,
        on_batch: Optional[Callable[[List[Indicator]], None]] = None,
    ) -> Generator[List[Indicator], None, None]:
        """
        Process all files in a directory as a stream.
        
        Args:
            log_dir: Directory containing log files
            on_batch: Optional callback called with each batch
            
        Yields:
            List of Indicator objects for each batch
        """
        log_path = Path(log_dir)
        if not log_path.exists():
            raise FileNotFoundError(f"Log directory not found: {log_dir}")
            
        supported = {".json", ".jsonl", ".ndjson", ".log", ".txt", ".csv"}
        
        if log_path.is_file():
            file_paths = [log_path]
        else:
            file_paths = [
                p for p in sorted(log_path.rglob("*"))
                if p.is_file() and p.suffix.lower() in supported
            ]
            
        for file_path in file_paths:
            try:
                yield from self.process_file_stream(file_path, on_batch)
            except Exception as e:
                logger.error(f"Failed to process {file_path}: {e}")
                continue
                
    def get_store(self) -> IndicatorStore:
        """Return the accumulated indicator store."""
        return self.store
        
    def get_stats(self) -> dict:
        """Return processing statistics."""
        return {
            "processed": self._processed_count,
            "errors": self._error_count,
            "store_stats": self.store.stats(),
        }


class RealTimeProcessor:
    """
    Real-time log processor for live feeds.
    Uses a queue-based architecture for asynchronous processing.
    """
    
    def __init__(
        self,
        correlation_callback: Optional[Callable] = None,
        batch_window_seconds: int = 5,
    ):
        """
        Args:
            correlation_callback: Called when correlation matches are found
            batch_window_seconds: Time window for batching indicators
        """
        self.correlation_callback = correlation_callback
        self.batch_window_seconds = batch_window_seconds
        self.queue: queue.Queue = queue.Queue(maxsize=10000)
        self.store = IndicatorStore()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        
    def start(self):
        """Start the real-time processing thread."""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._process_loop, daemon=True)
        self._thread.start()
        logger.info("Real-time processor started")
        
    def stop(self):
        """Stop the real-time processing thread."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("Real-time processor stopped")
        
    def feed(self, raw_entry: dict):
        """
        Feed a raw log entry into the real-time processor.
        
        Args:
            raw_entry: Raw log entry dict
        """
        try:
            self.queue.put_nowait(raw_entry)
        except queue.Full:
            logger.warning("Real-time queue full, dropping entry")
            
    def _process_loop(self):
        """Main processing loop for real-time mode."""
        batch: List[Indicator] = []
        last_flush = datetime.now(timezone.utc)
        
        while self._running:
            try:
                # Get entry with timeout
                try:
                    raw_entry = self.queue.get(timeout=1)
                except queue.Empty:
                    # Flush batch if window expired
                    now = datetime.now(timezone.utc)
                    if batch and (now - last_flush).total_seconds() >= self.batch_window_seconds:
                        self._flush_batch(batch)
                        batch = []
                        last_flush = now
                    continue
                    
                # Process entry
                try:
                    event = normalize(raw_entry)
                    if not event:
                        continue
                        
                    features = extract_features(event)
                    indicators = features_to_indicators(features)
                    
                    for ind in indicators:
                        batch.append(ind)
                        self.store.add(ind)
                        
                except Exception as e:
                    logger.warning(f"Error processing real-time entry: {e}", exc_info=False)
                    continue
                    
                # Flush batch if size or time threshold reached
                now = datetime.now(timezone.utc)
                if len(batch) >= 100 or \
                   (batch and (now - last_flush).total_seconds() >= self.batch_window_seconds):
                    self._flush_batch(batch)
                    batch = []
                    last_flush = now
                    
            except Exception as e:
                logger.error(f"Error in real-time processing loop: {e}")
                continue
                
        # Flush remaining batch
        if batch:
            self._flush_batch(batch)
            
    def _flush_batch(self, batch: List[Indicator]):
        """Flush a batch and trigger correlation if callback provided."""
        if not batch or not self.correlation_callback:
            return
            
        try:
            # Trigger correlation callback
            self.correlation_callback(self.store, batch)
        except Exception as e:
            logger.error(f"Error in correlation callback: {e}")
            
    def get_store(self) -> IndicatorStore:
        """Return the accumulated indicator store."""
        return self.store
