# GopFramebuffer

::: warning LLM-Docs progress and PR requirement
Before modifying `GopFramebuffer` or submitting a display or scanout pull request, check [UniXNU/LLM-Docs](https://github.com/UniXNU/LLM-Docs) for current progress, boot arguments, direct-scanout invariants, and known limits. Any GPU or display pull request must update `UniXNU/LLM-Docs` and cross-link both pull requests per [CONTRIBUTING.md](https://github.com/UniXNU/LLM-Docs/blob/main/CONTRIBUTING.md).
:::

Start with the [adaptation procedure](/porting/display) for board inputs, source changes, build integration and verification order.

Framebuffer presentation using the firmware GOP handoff.

[Source repository](https://github.com/UniXNU/GopFramebuffer).

The implementation reads the firmware framebuffer through PE_current_console and integrates with the selected MobileFramebuffer ABI. Board hooks supply display policy and GPU scanout integration.

Direct display fixes each swap's target at its first successful GPU fence query. Busy or unavailable queries retry after 200 microseconds. A 250-millisecond wait records a slow frame and continues waiting. The previous frame remains displayed until completion or swap cancellation; cancellation clears the retry timer and target.

## Legacy CPU frame sampling

The Cheeseburger legacy CPU backend disables full-page diagnostic overlays and
painted test patterns by default. A compact top-left heartbeat reports transfer
and retirement counters plus 32x32 source/destination samples: non-black
percentage, frame-to-frame content-change count and sample status. Sampling
uses the source format and real strides, skips the diagnostic rectangle, takes
the source before the copy and the destination after it, and records a digest
instead of allocating a frame-sized buffer. A diagnostic draw epoch rejects
samples if the tiny heartbeat overlaps a transfer.

`MobileGestaltHelper` is observed without keeping it resident; its last exit
count, raw `rv`, reason namespace and reason code are exported and shown in the
compact block.

## Integration

The catalog records implementation scope, hardware and OS requirements, board dependencies, revision, build stage, outputs, and runtime identifiers. The selected profile orders build commands by dependency.

```sh
./unixnu build kernel -D /path/to/device
```

[Component catalog](/reference/components)

Frame diagnostics retain allocation, command, completion and GPU/display timing. Pixel capture is disabled. See [GPU frame diagnostics](/porting/gpu-diagnostics).

Frame diagnostics read physical addresses from prepared direct-display slots. Validation reports zero until mapping, and the flip records the mapped address. Diagnostic observers do not prepare descriptors or query their physical segments.
