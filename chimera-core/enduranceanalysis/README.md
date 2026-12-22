# Endurance analysis

Module `chimera.dev/enduranceanalysis`, standard library only. It judges a
recording made by the app's 24-hour endurance test (`samples.jsonl`): how
many probes succeeded, the gaps between samples, outages and how long
recovery took, latency percentiles (successful probe exchanges, not packet
round trips), and how memory and goroutines moved.

The app runs it on every endurance export and adds the result as
`analysis.json` next to `samples.jsonl` and `summary.json`. Its pass
criteria come from the recorder's own schedule: a gap is three missed
sample intervals, and a complete run needs about nine tenths of its
planned samples.

Counters and resource figures describe the run; they are not proof of a
leak. The report holds no network identifiers. Inputs are bounded to one
million samples and 64 KiB per line.

Run `go test ./...` from this directory.
