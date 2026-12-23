# DockGuard AI demo

[![Live Demo](assets/live-demo.svg)](https://adking-zzz.github.io/dockguard-ai/)

The [interactive demo](https://adking-zzz.github.io/dockguard-ai/) runs in your browser with saved results from [Docker CI](https://github.com/adking-zzz/dockguard-ai/actions/runs/51004141395). No image is scanned and no data is sent to Gemini when you use the controls.

[![DockGuard shows a passing gate with one HIGH finding and CVSS scores from NVD and Red Hat](assets/dockguard-preview.png)](https://adking-zzz.github.io/dockguard-ai/)

## Try the three tabs

1. **CVSS & Policy** — Select `CVE-2025-47273` to compare NVD (8.8) with Red Hat (7.1). Both scores fall in the HIGH band. Set **Số lỗi HIGH tối đa** to 0 to block the single HIGH finding. Select **Đặt lại** to restore the original limit of 5.
2. **Gemini AI** — Compare the advisory with the original JSON. The saved Gemini response describes the original run, even when you change the simulated threshold.
3. **Bản vá Python** — Compare the shipping fees at 499, 500 and 501. This separate example uses a handwritten response to illustrate a boundary fix.

## Run offline

Open [DockGuard-Demo.html](DockGuard-Demo.html), choose **Download raw file** and open the downloaded HTML in a browser. The offline file contains all three tabs.

## Documentation

[Architecture](architecture.md) · [Security policy](security-policy.md) · [AI agent](ai-agent.md) · [Testing](testing.md) · [Project README](../README.md)

## Updating the public demo

GitHub Pages serves the root of the `gh-pages` branch. When the demo changes, copy the reviewed `docs/DockGuard-Demo.html` to `index.html` on that branch and refresh the screenshot in `docs/assets/`. Keep `.nojekyll` in place.
