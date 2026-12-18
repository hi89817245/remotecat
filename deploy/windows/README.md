# RemoteCat Windows UAC Manifests & Defender Clean-Build Compliance

RemoteCat ships **two explicit Windows binaries** compiled from pure Go (`CGO_ENABLED=0`, no UPX, no packing, no obfuscation, no UAC bypass):

| Binary | Embedded `requestedExecutionLevel` | `uiAccess` | Intended Use |
| :--- | :--- | :--- | :--- |
| `remotecat-agent-windows-amd64.exe` | `asInvoker` | `false` | Standard user support sessions (zero UAC prompt; suitable for Microsoft Store MSIX / non-admin troubleshooting) |
| `remotecat-agent-windows-amd64-admin.exe` | `requireAdministrator` | `false` | Elevated IT maintenance (standard Windows UAC consent prompt appears cleanly before launch) |

## Microsoft Security Intelligence (Windows Defender) Submission

1. Run `bash scripts/build.sh` to build binaries, embed COFF `RT_MANIFEST` resources, verify PE headers, and generate `dist/wd_submission_report.json` + `dist/remotecat-0.2.0.zip` + `dist/SHA256SUMS.txt`.
2. Submit the release package at **https://www.microsoft.com/en-us/wdsi/filesubmission** under **Software Developer** (sign in with Microsoft account).
3. Attach `dist/remotecat-0.2.0.zip` and cite the exact SHA-256 hashes and behavior disclosure in `dist/wd_submission_report.json`.
4. Note: Unsigned builds change SHA-256 on every recompile and require re-submission per release; for recurring commercial releases, sign with a low-cost **OV Code Signing certificate (~US$150–$220/yr)** or distribute the `asInvoker` edition via **Microsoft Store MSIX (NT$0)**.
