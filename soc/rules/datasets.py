"""Chuẩn hoá sự kiện LANL về field kiểu ECS cho engine luật (và để nạp vào Elasticsearch).

Làm giàu (enrichment) giống pipeline ingest của SIEM – chỉ dùng thông tin có sẵn lúc sự kiện tới:
  user.kind (từ tên tài khoản), network.remote (nguồn ≠ đích).
Cột nhãn is_redteam chỉ để ĐÁNH GIÁ – luật không được dùng.
"""
import numpy as np
import pandas as pd

import soc.config  # noqa: F401  (thêm ml/src vào sys.path)
from config import LANL_EVENTS_DIR, SECONDS_PER_DAY
from features import account_type, load_day

LANL_RENAME = {"time": "@timestamp", "src_user": "user.name", "dst_user": "user.target.name",
               "src_comp": "source.host", "dst_comp": "destination.host",
               "auth_type": "auth.type", "logon_type": "logon.type",
               "orientation": "event.action", "result": "event.outcome"}


def lanl_day(day: int) -> pd.DataFrame:
    df = load_day(LANL_EVENTS_DIR / f"auth_day{day:02d}.parquet").rename(columns=LANL_RENAME)
    users = df["user.name"]
    kinds = account_type(pd.Series(users.cat.categories))
    df["user.kind"] = pd.Categorical.from_codes(
        pd.Categorical(kinds, categories=["human", "machine", "system", "other"]).codes[
            users.cat.codes.values], categories=["human", "machine", "system", "other"])
    df["network.remote"] = df["source.host"].astype(str).values \
        != df["destination.host"].astype(str).values
    df["event.dataset"] = "lanl.auth"
    return df


def lanl_day_of(ts) -> np.ndarray:
    return np.asarray(ts) // SECONDS_PER_DAY
