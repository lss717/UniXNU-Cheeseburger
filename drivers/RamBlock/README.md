# RamBlock

RAM-backed block device and sparse seed storage.

used for the RAM-backed Data volume and the optional persistent overlay.

The device reports a solid state medium (`Device Characteristics`, `Medium
Type`), which XNU reads through DKIOCISSOLIDSTATE for its I/O throttle periods,
read-ahead and page-in cluster sizes, and the swap thresholds when the swap
files live on it.

Build and interface details: [documentation](https://unixnu.com/drivers/ram-block). Component sources and dependencies: [catalog](https://unixnu.com/reference/components).

## Large volatile Data disks

A board may explicitly opt a large packed `DBRDISK1` Data seed into volatile
writes by implementing `native_ram_block_volatile_big()`. The large-disk path is
enabled only when that opt-in returns true and `native_ufs_store_mode()` is
zero. Boards without the opt-in, including persistent boards whose store is
absent or fails, keep the seed read-only.

The immutable seed remains in `SeedDisk.h`. Modified pages are allocated on
demand in 4 KiB units in `BigVolatileDisk.h` (an open-addressed map bounded to
1 GiB); reads prefer a modified page, then the seed page, then zero. A first
partial write copies the seed page or zero page before merging. Allocation and
mapping failures stop at a truthful byte count and return `kIOReturnNoMemory`.
The block driver's gate serializes this path, and `free()` releases every
modified page and map allocation.

`native_ram_block_write_bytes`, `native_ram_block_refused_writes` and the first
error code/time are exported in the block counters and shown on the board's
status page.

## Direct mode

With the persistent store open read-write, changed pages live only in the store
window (`PersistOverlay.h`) and the seed answers for the rest (`DirectDisk.h`).
Requests run concurrently: reads take no lock; a write holds its page range and
the flush lock shared and commits its bitmap bits under one lock; a flush holds
the flush lock exclusive, so every bit it writes names a page its first sync made
durable. Staging buffers come from a pool of eight.

The store runs write back when the board offers cached writes, unless
`data-fua=1`: a synchronize, or the idle timer 5 s after a write, makes the
pages and then their bitmap blocks durable. A synchronize with no write since
the last flush sends no command.

`Test/concurrent.cpp` runs readers, writers, a flusher and power-loss snapshots
with the same lock structure in write-back and write-through modes; build it
with `-fsanitize=thread` as well. `Test/writeback.cpp` covers flush failures.
`Test/bigvolatile.cpp` covers a 40 GiB pure-memory disk: sparse modifications,
seed holes, cross-page and partial writes, first/last LBA, short copies, OOM,
rebuild and serialized callers.
