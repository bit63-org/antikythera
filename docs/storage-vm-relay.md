# Storage VM relay: messages and rules

The relay is hull's only new process on the path of a tenant's emulated
NVMe controller (`.kiro/specs/storage-vm-nvme/`, Requirement 3). It is the
vfio-user server the tenant's Cloud Hypervisor connects to, and it
forwards each message to the storage VM's libvfio-user over vsock after
rewriting the parts that cannot cross: file descriptors. This page records
the rules the relay applies, so the storage VM's side (overlay patches
0003 and 0004 of libvfio-user, and SPDK) and hull's side (task 5) agree
with it.

The rules live in `src/hull/storage_relay/`: `vfio_user_wire` (message
checks), `window_table`, `notify` and `relay_session` (one controller).
The session does no I/O; the relay process (task 4b) feeds it whole
messages and carries out what it returns. Tests are in
`tests/storage_relay_test.cpp`; fuzz targets `fuzz_relay_session`,
`fuzz_window_table` and `fuzz_relay_notify`.

## A message proxy, not a libvfio-user device

The task list says "libvfio-user pass-through server". The relay is
instead a proxy at the vfio-user message level: libvfio-user's server
API consumes messages itself and hands a device callbacks with the fds
already mapped, so a pass-through device built on it would have to
rebuild each message from callbacks, map tenant memory it must never
touch, and carry all of libvfio-user's message handling on the host. The
proxy reads only the message headers and the few bodies it rewrites, and
never maps tenant memory (Requirement 3.3).

## What is checked

Every message from either side is length-checked against its header,
which must be at most 1 MiB of data plus headers, with known flag bits.
A tenant whose stream is out of step (a bad header, or a reply where a
command belongs) is disconnected; a storage VM that sends anything
malformed, or a reply nobody asked for, is treated as gone (below).

## Tenant commands

| Command | What the relay does |
|---|---|
| `VERSION` | Forwarded; kept for replay. Only once per connection. Held until a storage VM is up if the tenant is first. |
| `DMA_MAP` | One fd, whose `(st_dev, st_ino)` must be one of the tenant's windows and whose range must lie inside it; else refused with `EPERM` and reported as a host fault. Rewritten with flag bit 31 and `{u32 window, u32 0}` after the struct; the fd is closed. Page-aligned, no overlap with an existing map. |
| `DMA_UNMAP` | Must name an existing map exactly; no dirty bitmap. |
| `DEVICE_SET_IRQS` | `DATA_EVENTFD` with `ACTION_TRIGGER` only, one fd per vector: the fds stay in the relay and the storage VM gets `count` u32 notify slots as the data, where kernel VFIO puts the eventfds. Other data types carry no fds and pass through. |
| `REGION_READ`, `REGION_WRITE` | Passed through; BAR0 registers and config space reads are noted for the shadow. |
| `DEVICE_GET_INFO`, `GET_REGION_INFO`, `GET_IRQ_INFO` | Passed through; replies cached for while the storage VM is away. |
| `DEVICE_RESET` | Passed through. |
| Everything else | Refused with `EOPNOTSUPP`: IO fds (no ioeventfds in phase 1), device features, migration and DMA logging (tenants with emulated drives do not live-migrate yet), multi-write. |

Any fd on a command other than `DMA_MAP` and `DEVICE_SET_IRQS` is refused
with `EINVAL`.

## Storage VM replies and commands

- `GET_REGION_INFO` for the doorbell region with a sparse-mmap
  capability gets hull's doorbell file as its fd, with the region offset
  set to 0: the doorbell file mirrors the region's layout, so a sparse
  area at `0x1000` is at `0x1000` in the file, and every area must fit in
  it. The doorbell region is BAR0 for an NVMe controller (its doorbells)
  and BAR4 for a virtio-blk one (virtio-pci's notification area at
  `0x3000`, which SPDK never reads: it polls the rings); the first of the
  two the storage VM offers is the session's doorbell region, and the
  other is treated as any region. Any other mmap offer has its
  `MMAP` and `CAPS` flags cleared, since no fd crosses vsock; the tenant
  then reads and writes those regions through messages.
- The tenant's VMM gets the whole doorbell file through `SCM_RIGHTS` and
  can map or write any of it, so nothing the storage VM trusts lives
  there. The controller's window record (`proto/storage_vm_layout.hpp`)
  is in the storage VM's record table, `<doorbell dir>/sv-<n>/records`,
  its own ivshmem device that only hull and the storage VM's VMM open;
  the storage VM reads it when the relay's stream attaches and adds only
  those windows to the controller.
- `DMA_READ` and `DMA_WRITE` from the storage VM are refused with `EPERM`:
  every DMA goes through a window, and the relay never touches tenant
  memory on the storage VM's behalf.
- Region read replies must match the request's offset, region and count.
- A storage VM error reply to `DMA_MAP` takes the map back out of the
  relay's table.

## Notify protocol (phase 1 interrupts)

The storage VM sends frames on the relay's notify vsock port: `u16
count` (1 to 512), `u16 0`, then `count` records of `{u32 controller, u32
slot}`, little-endian. A slot is `(irq index << 16) | vector`, the number
the relay put in the rewritten `DEVICE_SET_IRQS`. The relay writes the
tenant's irqfd for each record. A frame that breaks these rules closes the
notify connection.

The storage VM's half is libvfio-user overlay patch 0005. A context
given `vfu_setup_irq_notify(ctx, fd, controller)` reads the slots out of
a `DEVICE_SET_IRQS` that has `DATA_EVENTFD` and no fds (exactly one u32
per vector; anything else is `EINVAL` and changes nothing), and raising
such a vector writes a one-record frame to `fd`. Contexts can share one
notify connection: a process-wide lock keeps frames whole. Without the
call libvfio-user behaves as upstream, where that message disables the
vectors. Each interrupt is its own frame for now.

## Direct interrupts (phase 2)

A controller added with the direct flag (`add_controller` flags bit 0,
which hull sets) also hands its MSI-X vectors below 64 to the notify
device hull gives every storage VM (Cloud Hypervisor patch 0003, device
`ak-ntf`, 64 slots per function, `proto/storage_vm_layout.hpp`):

1. The tenant's `DEVICE_SET_IRQS` goes to the storage VM with phase 1
   slots, as above. The relay then sends hull `irq_wire`: a generation,
   the first vector and the irqfds.
2. hull wires slot `function * 64 + vector` of the storage VM's notify
   device to each irqfd (`vm.notify-set`) and answers `irqs_wired` with
   the generation and whether all of them were wired.
3. On a yes the relay sends the storage VM its own `DEVICE_SET_IRQS` for
   those vectors whose generation still matches, each slot with bit 31
   (`VFU_IRQ_SLOT_DIRECT`) set. libvfio-user patch 0006 then raises such
   a vector with a store to `doorbells[vector]`, the row of the notify
   BAR the storage VM gave the context (`vfu_setup_irq_direct`), and
   KVM turns the store into the tenant's interrupt.

A vector the tenant sets again goes back to phase 1 under a new
generation; disabling the index forgets every offer; a storage VM that
goes takes its wiring with it, and `storage_up` offers every vector
again after the replay's phase 1 slots. A vector with bit 31 whose
context has no doorbell for it still comes as a frame, with the bit
cleared. hull unwires a controller's slots when it detaches.

## While the storage VM is away

The relay shadows CAP, VS, CC, CSTS, AQA, ASQ and ACQ from the register
traffic it forwards (a tenant's write never sets CAP, VS or CSTS), and
config space from the tenant's reads. While no storage VM is connected:

- BAR0 reads come from the shadow with `CSTS.CFS` set, so the driver
  resets the controller; writing `CC.EN = 0` clears `CSTS.RDY` and a
  shutdown request completes, so the driver gets as far as re-enabling.
  Reads elsewhere in BAR0, or of other regions, return zeros; unread
  config space returns `0xFF`.
- Config writes are queued (at most 64) for the next storage VM.
- DMA maps, unmaps and interrupt set-up update the relay's tables and
  succeed.
- Info queries are answered from the cache.
- Requests in flight when the storage VM went are answered the same way.

The shadow is NVMe's. A virtio-blk controller's BAR4 reads return zeros
while the storage VM is away, so its driver sees a device that has gone,
not one that resets; making a virtio-blk restart as transparent is left
to storage-vm-nvme task 11.

## Replay

When hull reconnects a restarted storage VM (only once helm has prepared
the function again and delivered the key, Requirement 7.3), the relay
sends, before anything of the tenant's: the tenant's `VERSION`, every DMA
map, the interrupt slots (one `DEVICE_SET_IRQS` per run of consecutive
vectors), queued config writes, and, if the tenant had the controller
enabled, AQA, ASQ, ACQ and then CC. Tenant messages that arrive meanwhile
wait (at most 64) and go through in order once the last replayed message
is answered. A storage VM that refuses a replayed message is reported as
a host fault and dropped.

## Window table

hull names a tenant's windows to the relay as: `u16 count` (1 to 16),
`u16 0`, `u32 0`, then `count` entries of `{u64 dev, u64 ino, u64 size,
u32 window, u32 0}`, little-endian. Sizes are non-zero multiples of
4 KiB; no file or window ID appears twice.

## The process

`ak-storage-relay --control PATH` (`src/hull/storage_relay/relay.cpp`,
`relay_main.cpp`) serves one storage VM. It is a single epoll loop with no
threads and no polling core (Requirement 3.6); writes are queued and
flushed on `EPOLLOUT`, so a slow peer stalls no one else, and a peer that
stops reading for more than 8 MiB is dropped.

hull starts it in its per-VMM jail (`relay_jail_spec()`): its own UID and
GID, fresh namespaces, no capabilities, and a Landlock ruleset that allows
only the executable and the control socket's directory. The relay opens
nothing itself. Everything it serves arrives over hull's `SOCK_SEQPACKET`
control socket as file descriptors (`control.hpp`):

| Frame | Direction | Carries |
|---|---|---|
| `add_controller` (1) | hull → relay | doorbell size and window table; fds: the tenant's listening socket, the doorbell file |
| `remove_controller` (2) | hull → relay | |
| `storage_up` (3) | hull → relay | fd: the stream hull connected to the storage VM's vfio-user port for the controller |
| `storage_down` (4) | hull → relay | hull fenced the storage VM (one per controller) |
| `notify_listener` (5) | hull → relay | fd: the listening socket the storage VM's notify connections reach |
| `irqs_wired` (6) | hull → relay | the generation of an `irq_wire`, and whether it was wired |
| `fault` (0x81) | relay → hull | the controller and the fault, to report as a host fault |
| `tenant_closed` (0x82) | relay → hull | the tenant's VMM hung up |
| `storage_lost` (0x83) | relay → hull | the relay dropped the storage VM's stream |
| `irq_wire` (0x84) | relay → hull | a generation, the first MSI-X vector and a count (start + count at most 64); fds: the irqfds |

Frames are `u16 type, u16 0, u32 controller`, then the body,
little-endian. hull does the Cloud Hypervisor hybrid-vsock work (the
`CONNECT <port>` line to the storage VM, and the `<socket>_<port>`
listener for the notify port), so the relay never needs a path to the
storage VM's sockets.

Each controller takes one tenant connection; a second is closed. Fds on
the tenant's stream are matched to the message they arrived with. The
relay never reads past the message it is reading: a UNIX stream read
runs on into the next `sendmsg`'s bytes and brings that one's fds
along, so a client that sends its next message before the reply would
otherwise have its fds given to the wrong message. When the
tenant hangs up, the relay starts a fresh session for the next one and
drops the storage stream, which belonged to the old client; hull
reconnects it.
