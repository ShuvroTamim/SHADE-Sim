#!/usr/bin/env python3
"""
SHADE-Sim week 3 -- dataset loading and task definition.

TASK FRAMING. The obvious framing is binary: AI or not. It is also the wrong
one, and getting this right is the difference between a paper that says
something and one that does not.

An organisation that has deployed an approved assistant does not want a
detector that flags LLM-shaped traffic, because that detector flags its own
sanctioned tool at full recall. The governance question is three-way:

    benign  |  sanctioned-ai  |  shadow-ai

We therefore report the 3-class problem as primary, and the binary
shadow-vs-rest problem as secondary. The single number that matters most is
neither overall accuracy nor macro-F1: it is the sanctioned -> shadow confusion
rate, because that is the false accusation an employee experiences, and the
shadow -> sanctioned rate, because that is the miss the organisation cares
about.

Grouping: every split and every fold is grouped by endpoint. A random split
puts one employee in both train and test, and since each employee is driven by
a persona with fixed class weights, the model can identify the employee and
infer the class. That inflates accuracy and measures memorisation.
"""

import json
import os
import sys

import numpy as np
import pandas as pd

META_COLS = ["run_id", "condition", "emp_id", "role", "persona", "label",
             "subclass", "provider_host", "src_port", "split",
             "prefix_packets"]

FORBIDDEN_SUBSTR = ["server_ip", "server_port", "dst_", "sni", "ja3", "ja4",
                    "client_ip", "timestamp"]

BENIGN = {"benign-web", "benign-saas", "benign-mail", "benign-filesync",
          "benign-video", "benign-chat"}
SANCTIONED = {"sanctioned-ai"}
SHADOW = {"shadow-ai-chat", "shadow-ai-bulk"}

CLASS3 = ["benign", "sanctioned-ai", "shadow-ai"]


def to_3class(label):
    if label in SHADOW:
        return "shadow-ai"
    if label in SANCTIONED:
        return "sanctioned-ai"
    return "benign"


def load(path, condition=None, prefix=None):
    """Load a SHADE-Bench CSV and attach task labels."""
    if not os.path.exists(path):
        sys.exit(f"FATAL: {path} not found. Build it with "
                 f"features/build_dataset.py (D14).")
    df = pd.read_csv(path)

    if condition is not None:
        df = df[df["condition"] == condition]
    if prefix is not None and "prefix_packets" in df.columns:
        df = df[df["prefix_packets"] == prefix]
    if df.empty:
        sys.exit(f"FATAL: no rows after filtering "
                 f"(condition={condition}, prefix={prefix})")

    df = df.copy()
    df["y3"] = df["label"].map(to_3class)
    df["y2"] = (df["y3"] == "shadow-ai").astype(int)
    return df


def feature_columns(df):
    """Feature columns, with a hard leakage guard.

    This check is cheap and catches the single most damaging mistake available
    in this project: reintroducing the destination and then reporting a
    behavioural result.
    """
    cols = [c for c in df.columns
            if c not in META_COLS and c not in ("y3", "y2")]
    leaked = [c for c in cols
              if any(f in c.lower() for f in FORBIDDEN_SUBSTR)]
    if leaked:
        sys.exit(f"FATAL: leakage columns present in features: {leaked}\n"
                 f"These identify the destination or the employee. Remove them "
                 f"from extraction rather than dropping them here, so the "
                 f"released dataset is clean too.")
    num = df[cols].select_dtypes(include=[np.number]).columns.tolist()
    dropped = set(cols) - set(num)
    if dropped:
        print(f"[data] dropping {len(dropped)} non-numeric column(s): "
              f"{sorted(dropped)[:5]}")
    return num


def xy(df, cols, task="y3"):
    X = df[cols].to_numpy(dtype=np.float64)
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    return X, df[task].to_numpy()


def groups(df):
    return df["emp_id"].to_numpy()


def describe(df, name="dataset"):
    print(f"\n[data] {name}: {len(df)} flows, "
          f"{df['emp_id'].nunique()} endpoints, "
          f"{df['condition'].nunique()} condition(s)")
    print("[data] 3-class balance:")
    for k, v in df["y3"].value_counts().items():
        print(f"   {k:16s} {v:7d}  ({v/len(df):5.1%})")
    if "split" in df.columns:
        print("[data] split sizes:", dict(df["split"].value_counts()))


def load_card(dataset_path):
    card = dataset_path.replace(".csv", ".card.json")
    if os.path.exists(card):
        with open(card) as fh:
            return json.load(fh)
    return {}
