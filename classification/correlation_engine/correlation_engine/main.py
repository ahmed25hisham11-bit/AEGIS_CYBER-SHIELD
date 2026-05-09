"""
main.py -- CLI entry-point for the Correlation-Based Threat Classification Engine.

Architecture Flow:
    1. Data Sources (Logs)
    2. Log Normalization
    3. Correlation Engine
    4. Threat Classification
    5. Scoring Engine
    6. Alert / Report

Usage:
    python main.py --logs "E:/AEGIS/Digital Evidence/Event_Logs_Syslogs/event_logs"

Optional flags:
    --config-dir   Path to config directory (default: ./config)
    --output       Path to output report file (default: ./output/threat_report.json)
    --log-level    Python logging level: DEBUG | INFO | WARNING (default: INFO)
"""

import argparse
import logging
import sys
import time
from pathlib import Path

# -- Ensure the project root is on the import path -------------------------
ROOT = Path(__file__).parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.log_loader        import load_logs
from core.normalizer        import normalize
from core.feature_extractor import extract_features
from core.indicator_engine  import features_to_indicators
from core.indicator_store   import IndicatorStore
from core.correlation_engine import CorrelationEngine
from core.threat_classifier import ThreatClassifier
from core.scoring_engine    import ScoringEngine
from core.alert_reporter    import AlertReporter
from core.stream_processor  import StreamProcessor, RealTimeProcessor
from core.attack_chain      import AttackChainDetector
from core.config_validator  import ConfigValidator


# --------------------------------------------------------------------------
# Logging setup
# --------------------------------------------------------------------------

def _setup_logging(level: str) -> None:
    num_level = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=num_level,
        format="%(asctime)s  %(levelname)-8s  %(name)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


# --------------------------------------------------------------------------
# Banner
# --------------------------------------------------------------------------

BANNER = """
+===================================================================+
|                                                                   |
|    AEGIS THREAT ENGINE                                            |
|    Correlation-Based Threat Classification Engine                 |
|    Aegis -- Cyber Shield                                          |
|                                                                   |
+===================================================================+
"""


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------

def run_pipeline(
    logs_dirs:  list[str],
    config_dir: str,
    output:     str,
    streaming:   bool = False,
    real_time:   bool = False,
) -> None:
    """
    Full end-to-end pipeline with optional streaming and real-time modes:
      load -> normalize -> extract -> store -> correlate -> classify -> score -> report
    
    Args:
        logs_dirs: List of log directories/files
        config_dir: Configuration directory
        output: Output report path
        streaming: Use streaming processing for large files
        real_time: Use real-time processing mode
    """
    logger = logging.getLogger("main")
    t0 = time.perf_counter()

    config_dir = Path(config_dir)
    
    # Validate configuration
    validator = ConfigValidator()
    rules_path = str(config_dir / "rules.json")
    mitre_path = str(config_dir / "mitre.json")
    
    is_valid, error = validator.validate_rules(rules_path, strict=True)
    if not is_valid:
        logger.error(f"Configuration validation failed: {error}")
        raise ValueError(f"Invalid configuration: {error}")
        
    is_valid, error = validator.validate_mitre(mitre_path)
    if not is_valid:
        logger.warning(f"MITRE validation warning: {error}")

    # =======================================================================
    # Phase 1: Data Sources (with streaming support)
    # =======================================================================
    if streaming or real_time:
        logger.info("Phase 1/6 - Streaming processing mode...")
        store = IndicatorStore()
        processor = StreamProcessor(batch_size=1000) if not real_time else None
        
        if real_time:
            # Real-time mode
            rt_processor = RealTimeProcessor()
            rt_processor.start()
            logger.info("Real-time processor started. Feed logs via rt_processor.feed()")
            # For CLI, we'll still process files but in streaming fashion
            processor = StreamProcessor(batch_size=100, real_time=True)
            
        total_processed = 0
        for log_d in logs_dirs:
            logger.info(f"Streaming from: {log_d}")
            try:
                for batch in processor.process_directory_stream(log_d):
                    total_processed += len(batch)
                    if total_processed % 1000 == 0:
                        logger.debug(f"Processed {total_processed} indicators...")
            except Exception as e:
                logger.warning(f"Failed to stream from {log_d}: {e}")
                
        store = processor.get_store() if processor else store
        store.seal()
        stats = store.stats()
        print(f"\n  [OK] Stream processed {stats['total_stored']} indicators")
        
    else:
        # Batch mode (original)
        logger.info("Phase 1/6 - Loading raw logs from multiple Data Sources...")
        raw_entries = []
        for log_d in logs_dirs:
            logger.info(f"Loading from: {log_d}")
            try:
                entries = load_logs(log_d)
                raw_entries.extend(entries)
            except Exception as e:
                logger.warning(f"Failed to load from {log_d}: {e}")

        if not raw_entries:
            logger.warning("No log entries found in any provided directories -- nothing to process.")
            return
        print(f"\n  [OK] Loaded {len(raw_entries)} raw log entries")

        # =======================================================================
        # Phase 2: Log Normalization (includes Feature Extraction & Indicators)
        # =======================================================================
        logger.info("Phase 2/6 - Log Normalization & Indicator Generation...")
        events = []
        skipped = 0
        for raw in raw_entries:
            try:
                event = normalize(raw)
                if event:
                    events.append(event)
                else:
                    skipped += 1
            except Exception as e:
                logger.warning(f"Error normalizing log entry: {e}", exc_info=False)
                skipped += 1
        print(f"  [OK] Normalised {len(events)} events ({skipped} skipped)")

        all_features = []
        for event in events:
            try:
                all_features.extend(extract_features(event))
            except Exception as e:
                logger.warning(f"Error extracting features: {e}", exc_info=False)
                continue
        print(f"  [OK] Extracted {len(all_features)} behavioral features")

        store = IndicatorStore()
        indicators = features_to_indicators(all_features)
        store.add_many(indicators)
        store.seal()                   # activate replay mode for historic log batches
        stats = store.stats()
        print(
            f"  [OK] {stats['total_stored']} indicators stored across "
            f"{stats['active_buckets']} host/user buckets "
            f"({stats['source_ip_count']} unique source IPs)"
        )

    # =======================================================================
    # Phase 3: Correlation Engine (with graph and temporal support)
    # =======================================================================
    logger.info("Phase 3/7 - Correlation Engine (Running rules with enhancements) ...")
    rules_path = str(config_dir / "rules.json")
    engine = CorrelationEngine(
        rules_path=rules_path,
        use_graph=True,
        use_temporal=True,
        validate_config=True,
    )
    matches = engine.evaluate(store, use_deduplication=True)
    print(f"  [OK] Correlation produced {len(matches)} rule match(es)")

    # Attack Chain Detection
    logger.info("Phase 3.5/7 - Attack Chain Detection...")
    chain_detector = AttackChainDetector()
    attack_chains = []
    all_indicators = []
    for host in store.get_all_hosts():
        for user in store.get_all_users():
            all_indicators.extend(store.get_recent(host=host, user=user, window_seconds=3600))
    
    if matches or all_indicators:
        attack_chains = chain_detector.detect_chains(matches, all_indicators)
        if attack_chains:
            print(f"  [OK] Detected {len(attack_chains)} attack chain(s)")
            for chain in attack_chains:
                logger.info(f"    Chain: {len(chain.phases)} phases, confidence: {chain.confidence:.2f}")
        else:
            print("  [INFO] No attack chains detected")
    else:
        print("  [INFO] No indicators available for attack chain detection")

    # Continue processing even if no matches (to generate empty report)
    if not matches:
        print("  [INFO] No correlated behaviors met rule criteria. Continuing with empty threat list...")

    # =======================================================================
    # Phase 4: Threat Classification (Enhanced MITRE mapping)
    # =======================================================================
    logger.info("Phase 4/7 - Threat Classification (MITRE enrichment, profiles) ...")
    classifier = ThreatClassifier(mitre_config_path=str(config_dir / "mitre.json"))
    classified_threats = classifier.classify(matches) if matches else []
    print(f"  [OK] Classified {len(classified_threats)} threats")

    # =======================================================================
    # Phase 5: Scoring Engine
    # =======================================================================
    logger.info("Phase 5/7 - Scoring Engine (Confidence and Severity) ...")
    scorer = ScoringEngine(
        scoring_config_path    = str(config_dir / "scoring.json"),
        thresholds_config_path = str(config_dir / "thresholds.json"),
    )
    scored_threats = scorer.score_threats(classified_threats)
    print(f"  [OK] Scored threats. {len(scored_threats)} met alert thresholds.")

    # =======================================================================
    # Phase 6: Alert / Report (with attack chains)
    # =======================================================================
    logger.info("Phase 6/7 - Alert / Report Generation ...")
    reporter = AlertReporter(output_path=output)
    final_report = reporter.report(scored_threats)
    
    # Add attack chains to report if available
    if attack_chains:
        logger.info("Phase 6.5/7 - Adding attack chains to report...")
        for chain in attack_chains:
            timeline = chain_detector.build_timeline(chain)
            chain_report = {
                "chain_id": chain.chain_id,
                "phases": [p.phase_name for p in chain.phases],
                "start_time": chain.start_time,
                "end_time": chain.end_time,
                "affected_hosts": list(chain.affected_hosts),
                "affected_users": list(chain.affected_users),
                "source_ips": list(chain.source_ips),
                "total_score": chain.total_score,
                "confidence": chain.confidence,
                "timeline": timeline,
            }
            # Append to report (assuming reporter supports this)
            if hasattr(reporter, 'add_chain'):
                reporter.add_chain(chain_report)

    elapsed = time.perf_counter() - t0
    print(f"\n  {'='*60}")
    print(f"  ENGINE COMPLETE -- {len(final_report)} threat(s) generated in {elapsed:.2f}s")
    print(f"  Report saved to : {output}")
    print(f"  {'='*60}\n")

    if not final_report:
        print("  [INFO] No threats met the alerting threshold for these logs.")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Aegis -- Correlation-Based Threat Classification Engine",
    )
    parser.add_argument(
        "--logs",
        nargs="+",
        default=[
            str(ROOT.parent.parent.parent / "Digital Evidence" / "Event_Logs_Syslogs" / "event_logs"),
            str(ROOT.parent.parent.parent / "Digital Evidence" / "Browser History" / "cache"),
            str(ROOT.parent.parent.parent / "Digital Evidence" / "Running Processes" / "cache" / "process_running.json"),
            str(ROOT.parent.parent.parent / "Digital Evidence" / "Registry (Windows)" / "cache"),
            str(ROOT.parent.parent.parent / "Digital Evidence" / "File System" / "cache")
        ],
        metavar="LOGS_DIR",
        help="Path(s) to directory containing raw log files",
    )
    parser.add_argument(
        "--config-dir",
        default=str(ROOT / "config"),
        metavar="CONFIG_DIR",
        help="Path to config directory (default: ./config)",
    )
    parser.add_argument(
        "--output",
        default=str(ROOT / "output" / "threat_report.json"),
        metavar="OUTPUT",
        help="Path for the JSON threat report (default: ./output/threat_report.json)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity (default: INFO)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Run the improvement verification test suite and exit",
    )
    parser.add_argument(
        "--verify-advanced",
        action="store_true",
        help="Run the advanced attack-chain verification test and exit",
    )
    parser.add_argument(
        "--streaming",
        action="store_true",
        help="Use streaming processing for large log files",
    )
    parser.add_argument(
        "--real-time",
        action="store_true",
        help="Use real-time processing mode",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    _setup_logging(args.log_level)
    print(BANNER)

    # -- Verification modes ------------------------------------------------
    if args.verify:
        from verify_improvements import run_test
        try:
            run_test()
        except Exception as exc:
            logging.getLogger("main").exception("Verification error: %s", exc)
            sys.exit(2)
        sys.exit(0)

    if args.verify_advanced:
        from verify_advanced import run_advanced_test
        try:
            run_advanced_test()
        except Exception as exc:
            logging.getLogger("main").exception("Advanced verification error: %s", exc)
            sys.exit(2)
        sys.exit(0)

    # -- Normal pipeline ---------------------------------------------------
    try:
        run_pipeline(
            logs_dirs  = args.logs,
            config_dir = args.config_dir,
            output     = args.output,
            streaming  = args.streaming,
            real_time  = args.real_time,
        )
    except FileNotFoundError as exc:
        logging.getLogger("main").error("Path error: %s", exc)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n  [!] Interrupted by user.")
        sys.exit(0)
    except Exception as exc:
        logging.getLogger("main").exception("Unexpected error: %s", exc)
        sys.exit(2)
