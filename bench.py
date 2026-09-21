import statistics, time
from detectors import inspect

payloads = [
    {"user": "alice", "message": "Please summarize the Q3 report"},
    {"email": "jane@example.com", "card": "4111 1111 1111 1111"},
    {"token": "aB3xK9mQ2vL7pR4tY8wZ1nC6dF5gH0jS"}
]

times =[]

for _ in range(5000):
    for p in payloads:
        t = time.perf_counter(); inspect(p)
        times.append((time.perf_counter() - t) * 1e6)

times.sort()
print(f"p50 {statistics.median(times):.0f} µs | p99 {times[int(len(times)*.99)]:.0f} µs")
