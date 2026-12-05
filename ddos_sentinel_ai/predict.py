"""
Standalone CLI Prediction Entrypoint for DDoS Sentinel AI.

Usage:
    python predict.py --input dataset/sample_dataset.csv
"""

from __future__ import annotations

import argparse
import os
import sys
import pandas as pd

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from utils.detection import DDoSDetectionEngine


def main() -> None:
    parser = argparse.ArgumentParser(description="Run DDoS Sentinel AI predictions on a CSV file.")
    parser.add_argument("--input", required=True, help="Path to CSV file with traffic flow features")
    parser.add_argument("--output", default=None, help="Optional path to save predictions CSV")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        raise FileNotFoundError(f"Input file not found: {args.input}")

    df = pd.read_csv(args.input)
    engine = DDoSDetectionEngine()
    result = engine.predict_dataframe(df)

    print("=" * 60)
    print("DDOS SENTINEL AI - BATCH DETECTION SUMMARY")
    print("=" * 60)
    print(f"Model Used       : {result['model_used']}")
    print(f"Total Analyzed   : {result['total_records']}")
    print(f"Normal Traffic   : {result['normal_count']}")
    print(f"DDoS Attacks     : {result['attack_count']}")
    print(f"Highest Severity : {result['highest_severity']}")
    print(f"Avg Confidence   : {result['avg_confidence']}%")

    if args.output:
        out_df = pd.DataFrame(result["records"])
        out_df.to_csv(args.output, index=False)
        print(f"Saved results to : {args.output}")


if __name__ == "__main__":
    main()
