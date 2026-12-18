# RamBlock

Start with the [adaptation procedure](/porting/platform) for board inputs, source changes, build integration and verification order.

Sparse RAM-backed block storage with optional persistent backing callbacks.

[Source repository](https://github.com/UniXNU/RamBlock).

RamBlock publishes the Data image as a block device. Its persistence interface uses native_ufs_store callbacks; the board supplies the storage and reset policy.

## Large volatile Data disks

A board whose Data volume is explicitly pure memory can implement
`native_ram_block_volatile_big()`. RamBlock enables on-demand 4 KiB modified
pages for a large `DBRDISK1` seed only when that explicit opt-in is present and
`native_ufs_store_mode()` is zero. A missing hook, an absent persistent store
or a failed persistent-store attach never switches a persistent board to
volatile writes.

Reads prefer the modified page, then the immutable seed page, then zero. Partial
writes first copy the seed or zero page. The modified-page map is bounded and
reports allocation failures with a short completion and
`kIOReturnNoMemory`; it is released in `free()`. The block driver's existing
gate serializes the non-direct path.

The driver exports completed write bytes, refused writes and the first error
code/time for status displays and post-run checks.

## Direct mode

With the persistent store open read-write, changed pages live only in the store
window and the seed answers for the rest. Requests run concurrently: reads take
no lock, writes to the same pages never overlap, and a flush waits for the
writes in progress, so every bitmap bit on the medium names a durable page. With
cached store writes the store runs write back (`data-fua=1` selects write
through); a synchronize with no write since the last flush sends no command.

## Integration

The catalog records implementation scope, hardware and OS requirements, board dependencies, revision, build stage, outputs, and runtime identifiers. The selected profile orders build commands by dependency.

```sh
./unixnu build kernel -D /path/to/device
```

[Component catalog](/reference/components)
