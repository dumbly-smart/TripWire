# Phase 1: eBPF tracer

## What is implemented

The tracer uses CO-RE C programs attached to syscall entry/exit tracepoints and
scheduler fork/exit tracepoints. It emits bounded metadata records into a BPF
ring buffer. The small libbpf loader writes JSONL, adds a userspace sequence and
wall-clock estimate, and periodically reports cumulative per-CPU ring-buffer
reservation failures. The Python CLI validates a cgroup v2 descendant and
passes its kernel cgroup ID to the loader. A per-thread in-flight map joins
syscall entry arguments to the syscall return value.

Observed calls include `execve`/`execveat`, `openat`, `connect`, `sendto`,
`write`, process creation calls, `unlink`/`unlinkat`, and rename variants. Path
and sockaddr reads are bounded. `write` records descriptor and byte count only;
it does not copy write buffers or socket payloads. IPv4/IPv6 sockaddr metadata
includes address family, address and host-order port.

## Why tracepoints and cgroups

The programs use kernel tracepoints because they expose stable, named syscall
and scheduler events without depending on internal function names or function
entry details. CO-RE relocates accesses to kernel types using BTF, but it does
not make every tracepoint or field universal: the target kernel still needs the
selected tracepoints and compatible BTF. Kprobes remain a possible fallback
only if a required behavior cannot be represented by tracepoints.

The CLI accepts a cgroup below `/sys/fs/cgroup`, resolves it without following
an escaping symlink, and uses the cgroup inode ID as the filter. A PID filter
would miss descendants created after tracing starts and would need continuous
fork/exec bookkeeping. A cgroup includes new descendants when the workload
inherits membership. The smoke test moves its workload shell into the cgroup
before running children. The loader itself remains outside the workload
cgroup.

## Verifier and ABI observations

An earlier accepted guest run showed clang compiling the BPF object and libbpf
loading and attaching all programs without a verifier rejection. A later
reproduction on Ubuntu 24.04 with kernel `6.8.0-146-generic` rejected
`enter_write`: verifier instruction 206 read `*(u64 *)(r7 +8)` and reported
`R7 invalid mem access 'scalar'`; libbpf returned `-13`. The `fd_is_socket`
helper had read `fdt->fd` through a direct CO-RE field dereference before using
it as a kernel pointer. The verifier treated that intermediate as a scalar.
The helper now obtains the fd-array pointer with `BPF_CORE_READ(fdt, fd)`,
checks it for null, and reads the selected entry with
`bpf_probe_read_kernel`. Negative descriptors and descriptors at or above
4096 remain unknown, and the tracer still records only descriptor metadata;
it never reads write-buffer contents. Reads from user memory use bounded
`bpf_probe_read_user_str`/`bpf_probe_read_user`; failed reads produce absent or
empty metadata instead of dereferencing the pointer directly. The event uses a
fixed-size ABI and a per-thread pending map to avoid dynamic allocation in BPF.

The first loader build failed exactly because `bpf_map_lookup_elem` lacked its
declaration (`loader.c:102: error: implicit declaration of function
‘bpf_map_lookup_elem’`); adding `<bpf/bpf.h>` fixed it. Live smoke traces then
showed that Linux passes `AT_FDCWD` as `dirfd=-100`, invalid fd arguments can be
negative, and `sched_process_fork` provides a child PID but this event ABI does
not emit a child TGID. The parser now accepts those emitted values and does not
require an unavailable child TGID. Regression tests cover each parser rule.

Ring-buffer reservation failures are accumulated in a per-CPU array map and
reported as a total. This smoke observed zero drops; it does not characterize
loss under sustained load. Userspace sequence numbers express ring-consumer
delivery order. Kernel monotonic timestamps are not used as a strict sort key:
concurrent producers can reserve records in one order and obtain timestamps in
another.

## Acceptance result

The latest Phase 0–2 acceptance is recorded in
[the 2026-12-18 guest record](phase0-2-guest-acceptance-20261218.txt). On
source commit `04b9842`, a fresh overlay from the provisioned Ubuntu 24.04 base
passed `make check`, all 219 Python tests, BPF verifier loading, and the Phase
1 smoke. The smoke emitted 285 ordered records (269 syscall, 6 fork, 7 exit,
3 stats), with zero drops. See the record for per-syscall counts and the Phase
2 join result.

The earlier [guest acceptance record](phase1-guest-acceptance.txt) and
[committed sample JSONL trace](../../data/samples/phase1-smoke.jsonl) are
historical evidence from an earlier smoke revision. They remain useful for
schema examples, but their counts do not describe the 2026-12-18 run.

## Known limits

- Only Ubuntu 24.04 amd64 / kernel `6.8.0-146-generic` was exercised. Ubuntu
  22.04 and other kernels/architectures remain unverified.
- Positive `write` events are tagged `fd_kind=socket` when the bounded fd-table
  lookup succeeds. Ordinary file writes remain ordinary syscall metadata;
  negative, high, or unresolvable descriptors stay unknown. Descriptor reuse
  races and unsupported write paths may still prevent classification. Payload
  bytes are never inspected.
- `sendto` and `connect` provide destination metadata when the syscall supplies
  a readable IPv4/IPv6 sockaddr. This does not observe every possible network
  path or identify application-layer intent.
- The per-thread pending map can lose unmatched entry/exit context if its
  capacity is exhausted; only ring-buffer reservation loss is currently
  counted explicitly.
- The smoke confirms operation on this VM; it is not a throughput, overhead,
  or detection-accuracy measurement.

## What to learn

- Linux kernel docs, “BPF Type Format (BTF)”, §1 Introduction and §3 BTF
  Encoding: <https://docs.kernel.org/bpf/btf.html>.
- `bpf-helpers(7)`, `bpf_probe_read_user_str` and `bpf_ringbuf_reserve`; then
  libbpf documentation, “BPF ring buffer”: <https://docs.kernel.org/bpf/ringbuf.html>.
- Linux kernel docs, “Tracepoints”: <https://docs.kernel.org/trace/tracepoints.html>,
  and `tracepoint:syscalls:sys_enter_openat`/`sys_exit_openat` in the guest's
  tracefs event format files under `/sys/kernel/tracing/events/`.
