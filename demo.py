# AI-assisted educational portfolio demo; independently review before operational use.
"""Offline reference implementation for a draft SPL authentication detection.
Run: python demo.py [--self-test]
No Splunk connection or production data. Fields and threshold are illustrative.
Equivalent SPL:
index=wineventlog EventCode=4625
| bin _time span=5m
| stats count as failures by _time, host, user
| where failures >= 10
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import unittest

def detect(events, threshold=10, window=300):
    if threshold < 1 or window < 1:
        raise ValueError("threshold and window must be positive")
    counts = Counter()
    for event in events:
        if event.get("EventCode") != 4625:
            continue
        ts = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
        if ts.tzinfo is None:
            raise ValueError("timestamps must include a timezone")
        bucket = int(ts.timestamp()) // window * window
        counts[bucket, event["host"], event["user"]] += 1
    return [
        {"window_start": datetime.fromtimestamp(t, timezone.utc).isoformat(),
         "host": h, "user": u, "failures": n, "attack": "T1110 candidate"}
        for (t, h, u), n in sorted(counts.items()) if n >= threshold
    ]

def fixture():
    rows = [{"time": f"2026-01-01T00:01:{i:02d}Z", "host": "LAB-DC",
             "user": "test-user", "EventCode": 4625} for i in range(12)]
    rows += [{"time": "2026-01-01T00:02:00Z", "host": "LAB-DC",
              "user": "other-user", "EventCode": 4625}]
    return rows

class Tests(unittest.TestCase):
    def test_threshold_and_grouping(self):
        self.assertEqual([r["failures"] for r in detect(fixture())], [12])
    def test_ignores_success_and_empty(self):
        self.assertEqual(detect([{"EventCode": 4624}]), [])
        self.assertEqual(detect([]), [])
    def test_bucket_boundary(self):
        a = {"host":"h","user":"u","EventCode":4625}
        self.assertEqual(detect([dict(a,time="2026-01-01T00:04:59Z"),
                                 dict(a,time="2026-01-01T00:05:00Z")],2), [])
    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect([], 0)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        unittest.main(argv=["demo"], verbosity=2)
    else:
        print(json.dumps({"dataset":"synthetic","alerts":detect(fixture()),
                          "caveat":"Candidate only; correlate successful logons and baseline."}, indent=2))
