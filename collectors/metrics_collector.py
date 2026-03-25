"""
Cloud Monitoring API collector.

Provides a unified interface to query time-series metrics and compute
aggregated statistics (min, max, avg, p95, peak_time) for any GCP resource.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

import numpy as np
from google.cloud import monitoring_v3
from google.cloud.monitoring_v3 import Aggregation
from google.protobuf import duration_pb2, timestamp_pb2

from analyzers.base import TimeSeries
from core.exceptions import MetricFetchError

logger = logging.getLogger(__name__)

# Sentinel: when passed as alignment_period_sec, the period is auto-computed
# from the query window to target ~1 440 data points (a good balance between
# peak capture and API response size).
_AUTO_ALIGNMENT_PERIOD = 0
_DEFAULT_ALIGNMENT_PERIOD_SECONDS = _AUTO_ALIGNMENT_PERIOD  # always auto-compute


class MetricsCollector:
    """
    Fetches Cloud Monitoring time-series data and computes descriptive statistics.

    Usage (from within an analyzer)::

        ts = collector.get_timeseries(
            metric_type="compute.googleapis.com/instance/cpu/utilization",
            resource_labels={"instance_name": "my-vm"},
            start=start,
            end=end,
        )
        if ts:
            print(ts.avg_val, ts.p95_val)
    """

    def __init__(self, credentials, project_id: str) -> None:
        self._client = monitoring_v3.MetricServiceClient(credentials=credentials)
        self._project_id = project_id
        self._project_name = f"projects/{project_id}"

    def get_timeseries(
        self,
        metric_type: str,
        resource_labels: dict[str, str],
        start: datetime,
        end: datetime,
        aligner: Aggregation.Aligner = Aggregation.Aligner.ALIGN_MEAN,
        reducer: Aggregation.Reducer = Aggregation.Reducer.REDUCE_MEAN,
        additional_filter: str = "",
        alignment_period_sec: int = _AUTO_ALIGNMENT_PERIOD,
    ) -> Optional[TimeSeries]:
        """
        Query a metric time series and return aggregated statistics.

        Args:
            metric_type:          Full metric type string.
            resource_labels:      Resource label filters for the MQL ``filter`` clause.
            start / end:          Query window (UTC).
            aligner:              Per-series alignment method (default: ALIGN_MEAN).
            reducer:              Cross-series reduction (default: REDUCE_MEAN).
            additional_filter:    Extra MQL filter fragment to append.
            alignment_period_sec: Bucket width in seconds (0 = auto-compute from window).

        Returns:
            Populated ``TimeSeries`` or ``None`` if no data points exist.

        Raises:
            MetricFetchError: On API failure.
        """
        # Auto-compute alignment period when not explicitly specified:
        # target ~1 440 buckets so peaks are captured without exploding data volume.
        if alignment_period_sec <= 0:
            total_secs = int((end - start).total_seconds())
            raw = max(60, total_secs // 1440)
            alignment_period_sec = next(
                (n for n in (60, 300, 600, 900, 1800, 3600) if n >= raw),
                3600,
            )

        filter_str = f'metric.type="{metric_type}"'
        for key, value in resource_labels.items():
            filter_str += f' AND resource.labels.{key}="{value}"'
        if additional_filter:
            filter_str += f" AND {additional_filter}"

        interval = monitoring_v3.TimeInterval(
            start_time=_to_pb_timestamp(start),
            end_time=_to_pb_timestamp(end),
        )
        aggregation = monitoring_v3.Aggregation(
            alignment_period=duration_pb2.Duration(seconds=alignment_period_sec),
            per_series_aligner=aligner,
            cross_series_reducer=reducer,
            group_by_fields=[f"resource.labels.{key}" for key in resource_labels.keys()],
        )

        try:
            request = monitoring_v3.ListTimeSeriesRequest(
                name=self._project_name,
                filter=filter_str,
                interval=interval,
                aggregation=aggregation,
            )
            results = list(self._client.list_time_series(request=request))
        except Exception as exc:
            rid = next(iter(resource_labels.values()), "unknown")
            raise MetricFetchError(metric_type, rid, exc) from exc

        if not results:
            logger.debug("No data for metric '%s' (labels: %s)", metric_type, resource_labels)
            return None

        # Flatten all points from all time series
        values: list[float] = []
        timestamps: list[datetime] = []
        for series in results:
            for point in series.points:
                try:
                    values.append(_extract_value(point.value))
                    ts_epoch = point.interval.end_time.timestamp()
                    timestamps.append(datetime.fromtimestamp(ts_epoch, tz=timezone.utc))
                except Exception:
                    continue

        if not values:
            return None

        arr = np.array(values)
        peak_idx = int(np.argmax(arr))

        return TimeSeries(
            metric_type=metric_type,
            values=values,
            timestamps=timestamps,
            min_val=float(np.min(arr)),
            max_val=float(np.max(arr)),
            avg_val=float(np.mean(arr)),
            p95_val=float(np.percentile(arr, 95)),
            peak_time=timestamps[peak_idx] if timestamps else None,
        )

    def get_timeseries_sum(
        self,
        metric_type: str,
        resource_labels: dict[str, str],
        start: datetime,
        end: datetime,
        additional_filter: str = "",
    ) -> Optional[TimeSeries]:
        """
        Convenience method: ALIGN_RATE / REDUCE_SUM — good for counter metrics
        (bytes transferred, request counts, operation counts, etc.)
        """
        return self.get_timeseries(
            metric_type=metric_type,
            resource_labels=resource_labels,
            start=start,
            end=end,
            aligner=Aggregation.Aligner.ALIGN_RATE,
            reducer=Aggregation.Reducer.REDUCE_SUM,
            additional_filter=additional_filter,
        )

    def get_timeseries_delta(
        self,
        metric_type: str,
        resource_labels: dict[str, str],
        start: datetime,
        end: datetime,
    ) -> Optional[TimeSeries]:
        """
        Convenience method: ALIGN_DELTA / REDUCE_SUM — good for cumulative
        counters (build counts, function executions, etc.)
        """
        return self.get_timeseries(
            metric_type=metric_type,
            resource_labels=resource_labels,
            start=start,
            end=end,
            aligner=Aggregation.Aligner.ALIGN_DELTA,
            reducer=Aggregation.Reducer.REDUCE_SUM,
        )


# ─── Private helpers ──────────────────────────────────────────────────────────

def _to_pb_timestamp(dt: datetime) -> timestamp_pb2.Timestamp:
    ts = timestamp_pb2.Timestamp()
    dt_utc = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    ts.FromDatetime(dt_utc)
    return ts


def _extract_value(typed_value) -> float:
    # proto-plus TypedValue wrappers do NOT expose HasField on the wrapper itself.
    # Use the underlying raw protobuf message (._pb) which fully supports HasField
    # and WhichOneof for oneof fields.
    pb = getattr(typed_value, "_pb", typed_value)
    which = pb.WhichOneof("value") if hasattr(pb, "WhichOneof") else None
    if which == "double_value":
        return float(pb.double_value)
    if which == "int64_value":
        return float(pb.int64_value)
    if which == "distribution_value":
        d = pb.distribution_value
        if d.count > 0:
            return float(d.mean)
    return 0.0
