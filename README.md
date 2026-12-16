# UTM for M1 iPad — Windows on ARM with D3D11 GPU acceleration

A fork of [UTM](https://github.com/utmapp/UTM) tuned for running **Windows 11 ARM64 with Direct3D 11
acceleration** on an **Apple M1 iPad** under **iPadOS 16** with Hypervisor.framework (UTM-HV).

Upstream UTM's 3D stack (QEMU virtio-gpu + virglrenderer **Neptune** + **DXMT** + the
`viogpu3d` Windows driver) is developed and tested on macOS. On an M1 iPad running iPadOS 16.3
it renders garbage, asserts inside Metal and, worst of all, **panics the whole iPad**. This fork
tracks down and fixes those problems one layer at a time.

> Reference device: iPad Air 5 (iPad13,16, M1, 8 GB), iPadOS 16.3 (20D47), Dopamine jailbreak,
> UTM-HV (`-accel hvf`), guest: Windows 11 ARM64 with UTM guest tools 0.1.276.

Builds come from GitHub Actions (`.github/workflows/ios-quick.yml`) on top of upstream's
prebuilt v5.0.9-2 sysroot; only DXMT, QEMU and UTM are rebuilt (each cached).

---

## Status at a glance

| Area | State |
| --- | --- |
| Desktop / Office / Edge with D3D11 acceleration | ✅ works |
| iPad kernel panics (`GFX DATA ABORT … agx_background`) | ✅ stopped (tessellation / GS mesh pipelines skipped) |
| Text and UI rendering (A8Unorm) | ✅ fixed |
| 16 KB host pages (no 4 KB IPA granule needed) | ✅ works with the blob-aligned driver |
| Ludashi / benchmark UAV crash (`MTLTextureUsage 0x20`) | ✅ fixed (pending re-test) |
| Native multi-touch for Windows | 🧪 in testing |
| Tessellation / geometry shaders | ⚠️ skipped → missing geometry in games / 3DMark |
| Heavy 3D (3DMark 11) | ❌ UTM killed by jetsam at the 8 GB per-process limit |
| Stage Manager multi-window: frozen frame + lost double-tap | ❌ iPadOS 16.3 system bug, see below |

---

## What has been done

### Rendering on iPadOS 16 Metal
- **A8Unorm render targets.** iPadOS 16.3 Metal refuses `MTLPixelFormatA8Unorm` as a render or
  blend target (the Feature Set Tables say otherwise). DXMT now renders A8 through an R8Unorm view:
  the shader converter routes alpha to red, blend state and write masks are remapped, clears and
  resolves go through the R8 view, and MSAA A8 is reported as unsupported. Fixes missing / garbled
  text across the Windows UI. (`patches/dxmt-a8-ios.patch`)
- **Texture atomics.** `MTLTextureUsageShaderAtomic` (0x20) is iOS 17 API; iPadOS 16 asserts on it.
  Both places DXMT requests it (UAV textures and buffer-backed texture views) are gated on Apple9.

### The iPad kernel panics
- Every panic was the same GPU-firmware fault: `GFX DATA ABORT … far=0x0/0x18 - agx_background(2)`.
- Ruled out by experiment: A8 changes, guest memory size, hostmem window size, 4 KB IPA granule,
  memory pressure (every panic report shows `memoryPressure: false`).
- **Root cause:** DXMT emulates D3D11 **tessellation** (and non-passthrough geometry shaders) with
  Metal **mesh pipelines**. On M1 + iPadOS 16.3 these crash the AGX firmware. Skipping those draws
  on pre-Apple9 GPUs stops the panics completely (Word, the volume flyout, logon UI were triggers).

### 16 KB pages instead of the private 4 KB IPA granule
- Neptune maps host blobs into the guest BAR at 4 KB offsets, which only works with
  `ipa-granule-size=0x1000` — a private Hypervisor API that UTM only enables together with Vulkan.
- QEMU: maps 4 KB-sized blobs with a 16 KB granule when the start is aligned, and advertises
  VIRTIO 1.4 `VIRTIO_GPU_F_BLOB_ALIGNMENT` with the host page size.
- `viogpu3d` driver ([Fectxd/viogpu-wddm `blobalign`](https://github.com/Fectxd/viogpu-wddm/tree/blobalign)):
  utmapp/viogpu-wddm PR #25 (blob alignment) **plus** 16 KB alignment for VidMm segment placements,
  which PR #25 misses (rings and DWM surfaces are placed by VidMm). Test-signed package built by CI.
- Result: Vulkan Driver can be set to *Disabled* and D3D11 still works with zero unaligned mappings.

### Stability / memory
- `hostmem` window 8 GB → 1 GB on iOS (UTM footprint 7.9 GB → ~4–5 GB).
- Diagnosed the "UTM silently disappears" case with `oslog`: jetsam `per-process-limit`
  at the raised 8192 MB limit (see *To do*).

### Input
- **Native touchscreen mode** (toolbar button *Mouse Mode / Touch Mode*, switches at runtime):
  a `virtio-multitouch-pci` device is always attached and fingers / Apple Pencil are sent as real
  touch contacts through QMP `input-send-event`. QEMU's multitouch device gets `ABS_X/ABS_Y` so the
  Windows vioinput driver no longer fails with Code 10. Trackpad / mouse keep driving the cursor.
  QEMUKit is forked ([Fectxd/QEMUKit](https://github.com/Fectxd/QEMUKit)) for a raw `qmpExecute`.

### Build pipeline
- iOS-only quick build on GitHub Actions: no Mac needed, prebuilt upstream sysroot,
  `DXMT_ONLY` / `QEMU_ONLY` rebuilds with caches, SDK guards for building with Xcode 26,
  pkg-config relocation for the prebuilt sysroot, prebuilt `ldid`, HV and JIT IPAs.

---

## To do

- **Tessellation & geometry shaders without panics.** Find which part of the mesh pipeline kills
  the firmware (tess-factor clamp, threadgroup/payload sizes, object stage) and avoid only that;
  otherwise use Metal's native post-tessellation vertex pipeline / compute emulation on M1.
- **Memory under heavy 3D.** 3DMark 11 grows UTM to 8 GB with a 3 GB guest. Add footprint and
  live-resource accounting to debug.log, find duplicates or leaks.
- **Touch mode** verification, gestures, coordinate mapping, Pencil.
- Exit/crash breadcrumbs in debug.log (`exit()` caller, last QEMU error unbuffered).
- Edge GPU-process crash loop investigation.
- Report findings upstream (utmapp/UTM #8284 and the Neptune / DXMT / viogpu-wddm projects).

## Known limitations

- **Stage Manager with several windows on stage** (iPadOS 16.3): any app's window may freeze on a
  stale frame and swallow the second tap of a double-tap. System bug, not UTM; no public fix or
  explanation found. Workaround: full screen, or keep UTM alone on stage. A SpringBoard tweak is
  being explored separately.
- GPU work is refused while UTM is in the background (`kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted`).
- Skipped tessellation / GS draws mean missing geometry in some games and benchmarks.

---

## Ideas / future direction

### Single-copy GPU memory on unified memory
Today every D3D11 texture/buffer lives twice: in guest RAM (aperture segment) and again as a Metal
resource, with copies on every update — the PC discrete-GPU model. On Apple Silicon CPU and GPU
share the same RAM, so the copy is pure waste.

Now that blobs map into the guest at 16 KB granularity, resources can be **host-allocated**:
a `MTLStorageModeShared` allocation is mapped straight into the guest's hostmem BAR (segment 2),
Windows writes into it and the GPU reads it — one copy, no transfer queue, real "dedicated GPU
memory" in Task Manager.

- Start with dynamic / constant buffers (written every frame, small, no tiling concerns).
- Large read-mostly textures stay in GPU-private (tiled/compressed) storage, but the guest-side
  copy can be released after upload.
- Expected wins: roughly half the memory for 3D workloads (fixes the jetsam kills) and much faster
  streaming / dynamic updates.
- Touches the Neptune UMD (Mesa), viogpu3d KMD, virglrenderer Neptune and DXMT.

### Other ideas
- Pressure-sensitive Apple Pencil as a Windows Ink pen (new QEMU pen device + vioinput HID pen).
- Better mouse-emulation gestures (port of the RDP-style rewrite in utmapp/UTM PR #7697).
- Stage Manager tweak for iPadOS 16.3 (see *Known limitations*).

---

## Contributing — bring your own AI pair programmer

Almost everything in this fork was found and fixed by **one iPad owner without a Mac, working with an
AI coding assistant**: reading panic logs and Metal assertions, bisecting by experiment, writing the
patches and letting GitHub Actions do the builds. You can do the same — and please do.

- Pick an item from *To do*, a crash you hit, or an idea above.
- Point your AI assistant (Claude Code, Codex, Cursor, …) at this repo and the relevant upstream
  projects (utmapp/dxmt, utmapp/virglrenderer, utmapp/qemu, utmapp/viogpu-wddm). Give it your
  `debug.log`, panic `.ips` or `oslog` capture and let it form and test hypotheses.
- Change one thing per experiment, keep logs, and back up your `.utm` before every test.
- No Mac needed: fork, push, and the `ios-quick` workflow builds the IPA for you
  (DXMT and QEMU are cached; UTM-only changes build in ~30 min).
- Send a pull request against `ios-atomic` (or open an issue with logs). Patches to DXMT and QEMU
  live in `patches/*.patch`; please describe what you tested and on which device / iPadOS version.

Reports from other M1/M2 iPads and other iPadOS versions are especially welcome.

## Using this fork

1. Install `UTM-HV-*.ipa` from [Releases](https://github.com/Fectxd/UTM-M1-iPad/releases) or the Actions artifacts (TrollStore / jailbreak).
2. Windows guest: UTM guest tools 0.1.276, then optionally the test-signed `viogpu3d` from
   `Fectxd/viogpu-wddm` (`bcdedit /set testsigning on`, import the bundled `.cer`).
3. For the 16 KB path set *Settings → UTM → Vulkan Driver* to *Disabled* (requires the
   blob-aligned driver); otherwise keep *Default*.
4. Back up your `.utm` before testing new builds.

Upstream README and license: see [utmapp/UTM](https://github.com/utmapp/UTM). This fork keeps the
original Apache-2.0 license.
