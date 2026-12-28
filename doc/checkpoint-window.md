# Single-peer checkpoint windows

Build with `./configure --enable-forked-checkpointing --enable-unique-checkpoint-filenames`
and `make -j`. Use a fresh coordinator, a private absolute checkpoint
directory, one application process and a controller reading the peer's
standard error. Keep automatic coordinator checkpoints disabled. The DL3
experiment uses `DMTCP_INCREMENTAL_CHECKPOINT=3` and `--no-gzip`.

Set both variables in the environment of `dmtcp_launch` to opt in.

| Variable | Values |
|---|---|
| `DMTCP_EXPERIMENT_WINDOW_MS` | 100, 500, 1000 or 2000 |
| `DMTCP_EXPERIMENT_CHECKPOINTS` | Number of generations, at least 2 |

Without these variables the ordinary coordinator-driven sequence applies.
The controller must keep draining standard error and send one
`dmtcp_command --coord-port "$PORT" -bc` per generation. Send the first
command after warmup, while the checkpoint thread is runnable.

The checkpoint thread emits two records per generation. All timestamps
use `CLOCK_MONOTONIC` in nanoseconds.

* `DMTCP_WINDOW_STOP <generation> <ack_ns>` follows acknowledgment from
  every user thread. At CP1 this follows the first request. At CP2 and
  later it **precedes** the request. The checkpoint thread holds the
  native resume lock as it waits for the coordinator. The forked writer
  can still run.
* `DMTCP_WINDOW <generation> <resume_ns> <deadline_ns>` reports the time
  sampled immediately after releasing that lock. The thread uses an
  absolute sleep until this time plus the selected interval, then enters
  the next native suspension. Record actual stop latency separately.
  The last deadline is zero. Restart clears the window state even when
  the captured environment contains the original settings.

For CP2 and later, issue the request only after receiving the stop record
for that generation **and** confirming durable publication of the previous
generation. Avoid job-control signals during the handoff. To abort while
held, use `dmtcp_command --coord-port "$PORT" --kill`. The controller
must enforce its own timeout and ensure the required image and metadata
synchronization. The blocking command alone cannot certify durability.

For CP2 and later, the application freeze runs from the stop acknowledgment
to the same generation's release. This includes the wait for the previous
writer. Measure processing time separately from the actual request.
The optional `DMTCP_EXPERIMENT_METRICS` freeze record starts before
suspension and includes the handoff wait in its preparation phase.

Run `python3 -B test/checkpoint_window.py` after building. The test delays
the first writer, verifies both application threads stay paused through
publication and resume after the request, then expands and restarts
an intermediate DL3 image without a controller.
