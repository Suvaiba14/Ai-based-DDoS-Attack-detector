"""
Dataset Loading, Cleaning, Feature Selection, and Leak-Free Preprocessing Pipeline
for DDoS Sentinel AI.

Supports CIC-IDS2017 / CIC-DDoS2019 CSV schemas as well as the included
synthetic demonstration dataset (`dataset/sample_dataset.csv`).
"""

from __future__ import annotations

from typing import Any
import numpy as np
import pandas as pd
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler


# 16 core CIC-IDS2017 / CIC-DDoS2019 compatible numeric flow features
CANONICAL_FEATURES: list[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "SYN Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
]

# Optional network context columns (never invented if absent)
METADATA_COLUMNS: list[str] = [
    "Source IP",
    "Destination IP",
    "Protocol",
    "Timestamp",
]

# Common column aliases found across CIC-IDS2017 / CIC-DDoS2019 variants
COLUMN_ALIASES: dict[str, str] = {
    "Dst Port": "Destination Port",
    "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s",
    "SYN Flag Cnt": "SYN Flag Count",
    "ACK Flag Cnt": "ACK Flag Count",
    "Pkt Size Avg": "Average Packet Size",
    "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Src IP": "Source IP",
    "Dst IP": "Destination IP",
}


def standardize_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Strip whitespace from column names and apply known CIC dataset aliases."""
    cleaned = df.copy()
    cleaned.columns = [str(col).strip() for col in cleaned.columns]
    rename_map = {
        col: COLUMN_ALIASES[col]
        for col in cleaned.columns
        if col in COLUMN_ALIASES and COLUMN_ALIASES[col] not in cleaned.columns
    }
    if rename_map:
        cleaned = cleaned.rename(columns=rename_map)
    return cleaned


def encode_label(value: Any) -> int:
    """Map raw dataset labels to binary classes: 0 = NORMAL, 1 = DDoS ATTACK."""
    if pd.isna(value):
        raise ValueError("Dataset contains missing target labels.")
    text = str(value).strip().upper()
    if text in {"0", "BENIGN", "NORMAL", "SAFE"}:
        return 0
    if text in {"1", "DDOS", "ATTACK", "MALICIOUS"} or "DDOS" in text or "FLOOD" in text or "DOS" in text:
        return 1
    raise ValueError(f"Unsupported label value encountered: '{value}'. Expected BENIGN/NORMAL or DDoS/ATTACK.")


def clean_training_dataframe(df: pd.DataFrame, feature_cols: list[str] | None = None) -> tuple[pd.DataFrame, dict[str, Any]]:
    """
    Clean raw dataset before splitting:
    - Standardize column headers
    - Remove duplicate rows
    - Convert feature columns to numeric
    - Replace +/-inf with NaN (actual imputation happens AFTER train/test split)
    - Encode target Label column
    """
    df = standardize_columns(df)
    features = feature_cols or CANONICAL_FEATURES

    missing_cols = [c for c in features if c not in df.columns]
    if missing_cols:
        raise ValueError(
            "Dataset is missing required feature columns: " + ", ".join(missing_cols)
        )
    if "Label" not in df.columns:
        raise ValueError("Training dataset must contain a 'Label' column (BENIGN / DDoS).")

    initial_rows = int(len(df))
    df = df.drop_duplicates().reset_index(drop=True)
    duplicates_removed = initial_rows - int(len(df))

    # Coerce feature columns to numeric and track inf / NaN counts
    inf_replaced = 0
    for col in features:
        df[col] = pd.to_numeric(df[col], errors="coerce")
        inf_mask = np.isinf(df[col].to_numpy(dtype=float, na_value=0.0))
        inf_count = int(np.sum(inf_mask))
        if inf_count > 0:
            inf_replaced += inf_count
            df.loc[inf_mask, col] = np.nan

    missing_values_found = int(df[features].isna().sum().sum())

    # Drop rows with missing Label and encode Label -> 0/1
    df = df.dropna(subset=["Label"]).reset_index(drop=True)
    df["target"] = df["Label"].apply(encode_label)

    summary = {
        "initial_rows": initial_rows,
        "duplicates_removed": duplicates_removed,
        "inf_replaced": inf_replaced,
        "missing_values_found": missing_values_found,
        "cleaned_rows": int(len(df)),
        "normal_count": int((df["target"] == 0).sum()),
        "attack_count": int((df["target"] == 1).sum()),
    }
    return df, summary


def prepare_train_test_data(
    df: pd.DataFrame,
    test_size: float = 0.2,
    k_features: int = 12,
    random_state: int = 42,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, dict[str, Any]]:
    """
    Split dataset FIRST, then fit imputer, SelectKBest feature selector, and
    StandardScaler strictly on X_train to guarantee zero data leakage.
    """
    cleaned_df, cleaning_summary = clean_training_dataframe(df, CANONICAL_FEATURES)
    X = cleaned_df[CANONICAL_FEATURES].copy()
    y = cleaned_df["target"].to_numpy(dtype=int)

    if len(np.unique(y)) < 2:
        raise ValueError("Dataset must contain both NORMAL and DDoS classes for training.")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    # 1. Median imputation fitted only on X_train
    full_imputer = SimpleImputer(strategy="median")
    X_train_imp = full_imputer.fit_transform(X_train)
    X_test_imp = full_imputer.transform(X_test)

    # 2. Feature selection (SelectKBest ANOVA F-value) fitted only on X_train
    k = min(k_features, len(CANONICAL_FEATURES))
    selector = SelectKBest(score_func=f_classif, k=k)
    X_train_sel = selector.fit_transform(X_train_imp, y_train)
    X_test_sel = selector.transform(X_test_imp)

    support_mask = selector.get_support()
    selected_features = [feat for feat, keep in zip(CANONICAL_FEATURES, support_mask) if keep]

    # Refit a clean imputer + scaler specifically on selected_features of X_train
    # so inference only requires the selected features (or full canonical set).
    imputer = SimpleImputer(strategy="median")
    X_train_sel_imp = imputer.fit_transform(X_train[selected_features])
    X_test_sel_imp = imputer.transform(X_test[selected_features])

    # 3. Feature scaling fitted only on X_train
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train_sel_imp)
    X_test_scaled = scaler.transform(X_test_sel_imp)

    raw_scores = np.nan_to_num(selector.scores_, nan=0.0, posinf=0.0, neginf=0.0)
    feature_scores = [
        {
            "feature": feat,
            "score": round(float(score), 4),
            "selected": bool(keep),
        }
        for feat, score, keep in sorted(
            zip(CANONICAL_FEATURES, raw_scores, support_mask),
            key=lambda item: item[1],
            reverse=True,
        )
    ]

    artifacts = {
        "imputer": imputer,
        "scaler": scaler,
        "selector": selector,
        "all_features": CANONICAL_FEATURES,
        "selected_features": selected_features,
        "feature_scores": feature_scores,
        "cleaning_summary": cleaning_summary,
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
    }
    return X_train_scaled, X_test_scaled, y_train, y_test, artifacts


def prepare_inference_dataframe(
    df: pd.DataFrame,
    selected_features: list[str],
    imputer: SimpleImputer,
    scaler: StandardScaler,
) -> tuple[np.ndarray, pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """
    Validate and preprocess an uploaded CSV or batch dataframe for ML inference.
    Never fabricates missing network metadata (Source IP, Destination IP, Protocol, Timestamp).
    """
    if df is None or df.empty:
        raise ValueError("The uploaded CSV file is empty.")

    df = standardize_columns(df)

    missing_features = [col for col in selected_features if col not in df.columns]
    if missing_features:
        raise ValueError(
            "Uploaded CSV does not match the trained model schema. Missing required features: "
            + ", ".join(missing_features)
        )

    work_df = df.copy()
    inf_replaced = 0
    for col in selected_features:
        work_df[col] = pd.to_numeric(work_df[col], errors="coerce")
        inf_mask = np.isinf(work_df[col].to_numpy(dtype=float, na_value=0.0))
        inf_count = int(np.sum(inf_mask))
        if inf_count > 0:
            inf_replaced += inf_count
            work_df.loc[inf_mask, col] = np.nan

    missing_values = int(work_df[selected_features].isna().sum().sum())
    if missing_values == len(work_df) * len(selected_features):
        raise ValueError("All feature values in the uploaded CSV are non-numeric or missing.")

    X_imp = imputer.transform(work_df[selected_features])
    X_scaled = scaler.transform(X_imp)

    # Preserve optional metadata ONLY if actually present; otherwise mark "N/A"
    meta_data = {}
    for col in METADATA_COLUMNS:
        if col in work_df.columns:
            meta_data[col] = work_df[col].fillna("N/A").astype(str).replace({"": "N/A", "nan": "N/A"})
        else:
            meta_data[col] = pd.Series(["N/A"] * len(work_df), index=work_df.index)

    metadata_df = pd.DataFrame(meta_data)
    stats = {
        "rows_processed": int(len(work_df)),
        "inf_replaced": inf_replaced,
        "missing_imputed": missing_values,
    }
    return X_scaled, metadata_df, work_df, stats
