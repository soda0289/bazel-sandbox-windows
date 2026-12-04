<#
.SYNOPSIS
    Opt-in end-to-end smoke test that the windows-sandbox strategy is actually
    engaged for actions and filters undeclared inputs (--filter-inputs), driven
    through a real Bazel build.

.DESCRIPTION
    This is intentionally NOT part of `bazel test //tests:all`. Unlike the
    probe-based enforcement suites (which exercise the sandbox binary directly at
    each Windows API surface), this test validates the *integration* layer that the
    probe tests structurally cannot: that Bazel's `windows-sandbox` strategy really
    passes `--filter-inputs`, that declared inputs resolve through the filter, and
    that a real action observes an undeclared input as ABSENT (NOT_FOUND), matching
    linux-sandbox's symlink forest rather than returning ACCESS_DENIED.

    It requires:
      * a PATCHED Bazel binary - built from a Bazel checkout with
        integration/bazel-9-windows-sandbox.patch or integration/bazel-10-windows-sandbox.patch
        applied (see integration/README.md). The stock Bazel does not
        wire the windows-sandbox flags this test relies on.
      * network + corporate certificate trust for Bazel module resolution. The
        default -HostJvmArgs trusts the Windows root store (Zscaler etc.); override
        or clear it if your environment resolves modules differently.

    The test builds a tiny workspace with these genrules:
      good    : reads a DECLARED input (a.txt)      -> must SUCCEED under the sandbox
      bad     : reads an UNDECLARED sibling (b.txt)  -> must FAIL with "cannot find the
                                                        file", not "Access is denied"
      overlay : WRITES an UNDECLARED scratch file    -> must SUCCEED (the write is
                                                        redirected into the write-overlay
                                                        backing store, not denied)
    A baseline run of `bad` under --spawn_strategy=local confirms b.txt is actually
    reachable, so the sandboxed failure is genuinely the filter hiding it.

.PARAMETER Bazel
    Path to the patched Bazel executable to drive the build.

.PARAMETER Sandbox
    Path to BazelSandbox.exe (with DetoursServices.dll beside it). Defaults to the
    repo's bazel-bin\BazelSandbox.exe.

.PARAMETER OutputUserRoot
    Bazel --output_user_root for the throwaway build. Defaults to a temp dir.

.PARAMETER HostJvmArgs
    Passed as --host_jvm_args. Defaults to trusting the Windows root cert store so
    module resolution works behind a corporate proxy. Pass '' to omit.

.PARAMETER KeepArtifacts
    Keep the temp workspace and output root instead of cleaning them up.

.EXAMPLE
    pwsh tests/integration/sandbox-strategy-smoke.ps1 -Bazel C:\path\to\patched-bazel.exe

.NOTES
    Exit codes: 0 = all assertions passed, 1 = a assertion failed,
    2 = missing prerequisite (bazel/sandbox/dll), 3 = environment could not resolve
    Bazel modules (network/cert) so the test was skipped.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Bazel,
    [string]$Sandbox,
    [string]$OutputUserRoot = (Join-Path ([System.IO.Path]::GetTempPath()) 'sbx_e2e_out'),
    [string]$HostJvmArgs = '-Djavax.net.ssl.trustStoreType=WINDOWS-ROOT',
    [switch]$KeepArtifacts
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$script:Passed = 0
$script:Failed = 0

function Pass { param([string]$Name) Write-Host ("  PASS  {0}" -f $Name); $script:Passed++ }
function Fail {
    param([string]$Name, [string]$Detail = '')
    Write-Host ("  FAIL  {0}{1}" -f $Name, $(if ($Detail) { " - $Detail" } else { '' }))
    $script:Failed++
}

# --- Resolve binaries -------------------------------------------------------
if (-not (Test-Path -LiteralPath $Bazel)) { Write-Error "Bazel not found: $Bazel"; exit 2 }
$Bazel = (Resolve-Path -LiteralPath $Bazel).Path

if ([string]::IsNullOrEmpty($Sandbox)) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $Sandbox = Join-Path $repoRoot 'bazel-bin\BazelSandbox.exe'
}
if (-not (Test-Path -LiteralPath $Sandbox)) {
    Write-Error "BazelSandbox.exe not found: $Sandbox (build //:BazelSandbox first)"; exit 2
}
$Sandbox = (Resolve-Path -LiteralPath $Sandbox).Path
$dll = Join-Path (Split-Path -Parent $Sandbox) 'DetoursServices.dll'
if (-not (Test-Path -LiteralPath $dll)) {
    Write-Error "DetoursServices.dll not found beside the sandbox: $dll"; exit 2
}

Write-Host "== windows-sandbox strategy smoke =="
Write-Host "   bazel:   $Bazel"
Write-Host "   sandbox: $Sandbox"

# --- Build the throwaway workspace ------------------------------------------
$ws = Join-Path ([System.IO.Path]::GetTempPath()) ("sbx_e2e_ws_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $ws | Out-Null
Set-Content -LiteralPath (Join-Path $ws 'MODULE.bazel') @"
module(name = "sbx_e2e", version = "0.0.1")
bazel_dep(name = "rules_cc", version = "0.2.17")
"@
Set-Content -LiteralPath (Join-Path $ws 'a.txt') 'declared-input-content'
Set-Content -LiteralPath (Join-Path $ws 'b.txt') 'UNDECLARED-secret-content'
Set-Content -LiteralPath (Join-Path $ws 'good_hdr.h') '#pragma once
inline int HermeticMagic() { return 42; }'
Set-Content -LiteralPath (Join-Path $ws 'undeclared_hdr.h') '#pragma once
inline int SecretMagic() { return 99; }'
Set-Content -LiteralPath (Join-Path $ws 'cc_hermetic_test.cc') @'
#include "good_hdr.h"
int main() { return HermeticMagic() == 42 ? 0 : 1; }
'@
Set-Content -LiteralPath (Join-Path $ws 'cc_bad_hdr.cc') @'
#include "undeclared_hdr.h"
int BadFn() { return SecretMagic(); }
'@
Set-Content -LiteralPath (Join-Path $ws 'pm_probe_tool.cc') @'
#include <windows.h>
#include <cstdio>
#include <cwchar>
#include <string>

static bool ContainsConfigHashLeak(const std::wstring& s) {
  return s.find(L"fastbuild") != std::wstring::npos ||
         s.find(L"-opt") != std::wstring::npos ||
         s.find(L"-ST-") != std::wstring::npos;
}

int wmain(int argc, wchar_t** argv) {
  if (argc != 3) return 2;
  wchar_t selfBuf[MAX_PATH * 2] = {};
  DWORD selfLen = GetModuleFileNameW(nullptr, selfBuf, MAX_PATH * 2);
  if (selfLen == 0 || ContainsConfigHashLeak(selfBuf) ||
      std::wstring(selfBuf, selfLen).find(L"bazel-out\\cfg\\") == std::wstring::npos) {
    fwprintf(stderr, L"bad self path: %ls\n", selfBuf);
    return 3;
  }

  HANDLE hIn = CreateFileW(argv[1], GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hIn == INVALID_HANDLE_VALUE) {
    fwprintf(stderr, L"open input failed: %ls (%lu)\n", argv[1], GetLastError());
    return 4;
  }
  wchar_t finalBuf[MAX_PATH * 2] = {};
  DWORD finalLen = GetFinalPathNameByHandleW(hIn, finalBuf, MAX_PATH * 2, FILE_NAME_NORMALIZED);
  char data[128] = {};
  DWORD bytesRead = 0;
  ReadFile(hIn, data, sizeof(data) - 1, &bytesRead, nullptr);
  CloseHandle(hIn);
  if (finalLen == 0 || ContainsConfigHashLeak(finalBuf) ||
      std::wstring(finalBuf, finalLen).find(L"\\bazel-out\\cfg\\") == std::wstring::npos) {
    fwprintf(stderr, L"bad input final path: %ls\n", finalBuf);
    return 5;
  }

  WIN32_FIND_DATAW fd = {};
  HANDLE hFind = FindFirstFileW(L"bazel-out\\*", &fd);
  if (hFind == INVALID_HANDLE_VALUE) {
    fwprintf(stderr, L"FindFirstFileW(bazel-out\\*) failed: %lu\n", GetLastError());
    return 6;
  }
  bool sawCfg = false;
  do {
    std::wstring name(fd.cFileName);
    if (name == L"." || name == L"..") continue;
    if (name == L"cfg") sawCfg = true;
    else {
      FindClose(hFind);
      fwprintf(stderr, L"unexpected bazel-out entry: %ls\n", name.c_str());
      return 7;
    }
  } while (FindNextFileW(hFind, &fd));
  FindClose(hFind);
  if (!sawCfg) return 8;

  std::string out = std::string("verified:") + std::string(data, bytesRead);
  HANDLE hOut = CreateFileW(argv[2], GENERIC_WRITE, 0, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hOut == INVALID_HANDLE_VALUE) {
    fwprintf(stderr, L"open output failed: %ls (%lu)\n", argv[2], GetLastError());
    return 9;
  }
  DWORD written = 0;
  WriteFile(hOut, out.data(), static_cast<DWORD>(out.size()), &written, nullptr);
  CloseHandle(hOut);
  return written == out.size() ? 0 : 10;
}
'@
@'
def _symlink_bundle_impl(ctx):
    # Reproduce aspect_rules_js / pnpm virtual-store layout in bazel-out:
    # a TreeArtifact directory (vstore/pkg) + a sibling declare_symlink
    # (vstore/peer_pkg -> ../peer_store/peer) mapped together into a test's
    # runfiles tree. When the test resolves vstore/pkg/entry.txt via realpath
    # out of .runfiles into bazel-out/.../bin/vstore/pkg/entry.txt and walks up
    # to sibling bazel-out/.../bin/vstore/peer_pkg/peer.txt, windows-sandbox
    # must grant the backing declare_symlink path in bazel-out as well as the
    # .runfiles link path.
    pkg_dir = ctx.actions.declare_directory("vstore/pkg")
    peer_target = ctx.actions.declare_directory("peer_store/peer")
    win_pkg = pkg_dir.path.replace("/", "\\")
    win_peer = peer_target.path.replace("/", "\\")
    ctx.actions.run(
        outputs = [pkg_dir, peer_target],
        executable = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        arguments = [
            "-NoProfile",
            "-Command",
            "New-Item -ItemType Directory -Force -Path '%s','%s' | Out-Null; Set-Content -LiteralPath '%s\\entry.txt' -Value 'entry-ok'; Set-Content -LiteralPath '%s\\peer.txt' -Value 'peer-dep-content'" % (
                win_pkg, win_peer, win_pkg, win_peer,
            ),
        ],
    )
    peer_link = ctx.actions.declare_symlink("vstore/peer.txt")
    ctx.actions.symlink(output = peer_link, target_path = "../peer_store/peer/peer.txt")

    runner = ctx.actions.declare_file(ctx.label.name + ".bat")
    script = (
        "@echo off\r\n" +
        "powershell.exe -NoProfile -Command \"" +
        "$root = if ($env:RUNFILES_DIR) { Join-Path $env:RUNFILES_DIR '_main' } elseif ($env:TEST_SRCDIR) { Join-Path $env:TEST_SRCDIR '_main' } else { '.' }; " +
        "$pkgItem = Get-Item -LiteralPath (Join-Path $root 'vstore\\pkg'); " +
        "$resolvedPkg = if ($pkgItem.Target) { [string]($pkgItem.Target | Select-Object -First 1) } else { $pkgItem.FullName }; " +
        "if ($resolvedPkg -notmatch 'bazel-out') { Write-Error ('Expected bazel-out realpath, got: ' + $resolvedPkg); exit 2 }; " +
        "$vstoreDir = Split-Path -Parent $resolvedPkg; " +
        "$peer = [System.IO.File]::ReadAllText((Join-Path $vstoreDir 'peer.txt')); " +
        "if ($peer -notmatch 'peer-dep-content') { exit 1 }\"\r\n"
    )
    ctx.actions.write(output = runner, content = script, is_executable = True)
    runfiles = ctx.runfiles(files = [pkg_dir, peer_link, peer_target])
    return [DefaultInfo(executable = runner, runfiles = runfiles)]

symlink_runfiles_test = rule(
    implementation = _symlink_bundle_impl,
    test = True,
)

def _pm_dep_impl(ctx):
    out = ctx.actions.declare_file(ctx.label.name + ".txt")
    ctx.actions.write(output = out, content = "mapped-input-payload")
    return [DefaultInfo(files = depset([out]))]

pm_dep = rule(implementation = _pm_dep_impl)

def _pm_action_impl(ctx):
    in_file = ctx.file.src
    out_file = ctx.actions.declare_file(ctx.label.name + ".out")
    args = ctx.actions.args()
    args.add(in_file)
    args.add(out_file)
    ctx.actions.run(
        inputs = [in_file],
        outputs = [out_file],
        executable = ctx.executable._tool,
        arguments = [args],
        mnemonic = "PathMappedProbe",
        execution_requirements = {"supports-path-mapping": "1"},
    )
    return [DefaultInfo(files = depset([out_file]))]

pm_action = rule(
    implementation = _pm_action_impl,
    attrs = {
        "src": attr.label(allow_single_file = True, mandatory = True),
        "_tool": attr.label(
            default = Label("//:pm_probe_tool"),
            executable = True,
            cfg = "exec",
        ),
    },
)
'@ | Set-Content -LiteralPath (Join-Path $ws 'defs.bzl')
@'
load(":defs.bzl", "symlink_runfiles_test")

# good declares a.txt as an input; bad reads b.txt WITHOUT declaring it.
# baseline is a distinct action (own output) that also reads the undeclared b.txt,
# used only to prove b.txt is reachable under --spawn_strategy=local. It must be a
# SEPARATE target from bad: a successful build of the identical action would
# populate Bazel's action cache (whose key does not include the undeclared b.txt)
# and the later sandboxed run would get a cache hit instead of re-executing.
genrule(
    name = "good",
    srcs = ["a.txt"],
    outs = ["good.out"],
    cmd_bat = "type a.txt > $@",
)

genrule(
    name = "bad",
    srcs = ["a.txt"],
    outs = ["bad.out"],
    cmd_bat = "type b.txt > $@",
)

genrule(
    name = "baseline",
    srcs = ["a.txt"],
    outs = ["baseline.out"],
    cmd_bat = "type b.txt > $@",
)

# overlay writes an UNDECLARED scratch file (not in outs) alongside its declared
# output. A bare filtering sandbox denies undeclared writes (Access is denied);
# with --write-overlay the write is transparently redirected into the throwaway
# overlay backing store, so the action SUCCEEDS and the real source tree is never
# touched. Success here is the positive proof that --write-overlay is engaged for
# windows-sandbox actions.
genrule(
    name = "overlay",
    srcs = ["a.txt"],
    outs = ["overlay.out"],
    cmd_bat = "echo overlay-scratch> scratch_undeclared.txt && type a.txt > $@",
)

# tmp_isolated verifies TMP, TEMP, and TMPDIR are isolated to <sandboxPath>\work
# instead of leaking the client environment's %TMP%/%TEMP%.
genrule(
    name = "tmp_isolated",
    srcs = ["a.txt"],
    outs = ["tmp_isolated.out"],
    cmd_bat = "(echo TMP=%TMP%& echo TEMP=%TEMP%& echo TMPDIR=%TMPDIR%& echo ok> \"%TMP%\\probe.tmp\") > $@",
)

symlink_runfiles_test(
    name = "symlink_runfiles",
)
'@ | Set-Content -LiteralPath (Join-Path $ws 'BUILD.bazel')

# --- Helpers ----------------------------------------------------------------
$startup = @("--output_user_root=$OutputUserRoot", '--windows_enable_symlinks')
if ($HostJvmArgs) { $startup += "--host_jvm_args=$HostJvmArgs" }
$sbxFlags = @(
    '--spawn_strategy=windows-sandbox',
    '--experimental_use_windows_sandbox=yes',
    "--experimental_windows_sandbox_path=$Sandbox"
)

function Invoke-Bazel {
    param([string[]]$BuildArgs)
    Push-Location $ws
    try {
        $out = & $Bazel @startup @BuildArgs '--enable_runfiles=yes' '--repo_env=BAZEL_MSVC_RUNTIME_VISUAL_STUDIO_EULA=1' 2>&1 | Out-String
        return [pscustomobject]@{ Code = $LASTEXITCODE; Output = $out }
    } finally { Pop-Location }
}

$exitCode = 1
try {
    # 1) Baseline: `baseline` (own action) under local must succeed, proving b.txt is
    #    reachable. It is a SEPARATE target from `bad` so its cache entry cannot be
    #    reused by the sandboxed `bad` run. If this fails on module resolution, the
    #    environment lacks network/cert - bail with guidance rather than a
    #    misleading test failure.
    Write-Host "-- baseline: //:baseline under --spawn_strategy=local (expect success)"
    $base = Invoke-Bazel @('build', '//:baseline', '--spawn_strategy=local')
    if ($base.Code -ne 0) {
        if ($base.Output -match 'registry|TLS error|PKIX|certification path') {
            Write-Host "  ENV   module resolution failed (network/cert). See -HostJvmArgs. Skipping."
            Write-Host $base.Output
            exit 3
        }
        Fail 'baseline //:baseline builds under local' "exit $($base.Code)"
        Write-Host $base.Output
    } else {
        Pass 'baseline //:baseline builds under local (b.txt reachable)'
    }

    # 2) good (declared input) under the sandbox must succeed.
    Write-Host "-- //:good under windows-sandbox (expect success)"
    $good = Invoke-Bazel (@('build', '//:good') + $sbxFlags)
    if ($good.Code -eq 0 -and $good.Output -match 'windows-sandbox') {
        Pass 'declared input builds under windows-sandbox'
    } elseif ($good.Code -eq 0) {
        Fail 'declared input builds under windows-sandbox' 'built, but no windows-sandbox process reported'
    } else {
        Fail 'declared input builds under windows-sandbox' "exit $($good.Code)"
        Write-Host $good.Output
    }

    # 3) bad (undeclared read) under the sandbox + --sandbox_debug must FAIL with
    #    NOT_FOUND (not denied) AND surface a human-readable DENY summary naming b.txt.
    Write-Host "-- //:bad under windows-sandbox + --sandbox_debug (expect NOT_FOUND + human-readable denial log)"
    $bad = Invoke-Bazel (@('build', '//:bad', '--sandbox_debug') + $sbxFlags)
    if ($bad.Code -eq 0) {
        Fail 'undeclared input hidden under windows-sandbox' 'build unexpectedly succeeded'
        Write-Host $bad.Output
    } elseif ($bad.Output -match 'cannot find the file') {
        Pass 'undeclared input reported NOT_FOUND (linux-sandbox parity)'
    } elseif ($bad.Output -match 'Access is denied') {
        Fail 'undeclared input reported NOT_FOUND (linux-sandbox parity)' 'got ACCESS_DENIED instead of NOT_FOUND'
    } else {
        Fail 'undeclared input reported NOT_FOUND (linux-sandbox parity)' 'build failed but with an unexpected error'
        Write-Host $bad.Output
    }

    if ($bad.Output -match 'denied accesses \(' -and $bad.Output -match 'DENY READ CreateFile .*\\b\.txt') {
        Pass '--sandbox_debug surfaces human-readable denial for undeclared b.txt'
    } else {
        Fail '--sandbox_debug surfaces human-readable denial for undeclared b.txt' "output:`n$($bad.Output)"
    }

    # 4) overlay (undeclared WRITE) under the sandbox must SUCCEED - the write is
    #    redirected into the write-overlay backing store rather than denied. This is
    #    the positive proof that --write-overlay is passed and engaged.
    Write-Host "-- //:overlay under windows-sandbox (expect success via --write-overlay)"
    $ov = Invoke-Bazel (@('build', '//:overlay') + $sbxFlags)
    if ($ov.Code -eq 0 -and $ov.Output -match 'windows-sandbox') {
        Pass 'undeclared write redirected into overlay (--write-overlay engaged)'
    } elseif ($ov.Code -eq 0) {
        Fail 'undeclared write redirected into overlay (--write-overlay engaged)' 'built, but no windows-sandbox process reported'
    } elseif ($ov.Output -match 'Access is denied') {
        Fail 'undeclared write redirected into overlay (--write-overlay engaged)' 'undeclared write was DENIED (overlay not engaged)'
        Write-Host $ov.Output
    } else {
        Fail 'undeclared write redirected into overlay (--write-overlay engaged)' "exit $($ov.Code)"
        Write-Host $ov.Output
    }

    # 5) tmp_isolated under windows-sandbox must isolate TMP/TEMP/TMPDIR to
    #    ...\sandbox\windows-sandbox\<id>\work rather than leaking client %TMP%.
    Write-Host "-- //:tmp_isolated under windows-sandbox (expect isolated <sandboxPath>\work TMP)"
    $tmpRes = Invoke-Bazel (@('build', '//:tmp_isolated') + $sbxFlags)
    if ($tmpRes.Code -eq 0) {
        $tmpOutFile = Get-ChildItem -Path (Join-Path $ws 'bazel-bin') -Filter 'tmp_isolated.out' -ErrorAction SilentlyContinue | Select-Object -First 1
        $tmpText = if ($tmpOutFile) { Get-Content -LiteralPath $tmpOutFile.FullName -Raw } else { '' }
        if ($tmpText -match 'TMP=.*\\sandbox\\windows-sandbox\\\d+\\work' -and
            $tmpText -match 'TEMP=.*\\sandbox\\windows-sandbox\\\d+\\work' -and
            $tmpText -match 'TMPDIR=.*\\sandbox\\windows-sandbox\\\d+\\work') {
            Pass 'TMP/TEMP/TMPDIR isolated to <sandboxPath>\work'
        } else {
            Fail 'TMP/TEMP/TMPDIR isolated to <sandboxPath>\work' "unexpected env output: $tmpText"
        }
    } else {
        Fail 'TMP/TEMP/TMPDIR isolated to <sandboxPath>\work' "exit $($tmpRes.Code)"
        Write-Host $tmpRes.Output
    }

    # 6) symlink_runfiles_test under windows-sandbox must grant both the .runfiles
    #    symlink path and the backing bazel-out declare_symlink artifact when a
    #    consumer resolves realpath out of .runfiles into bazel-out.
    Write-Host "-- //:symlink_runfiles under windows-sandbox (expect backing declare_symlink readable)"
    $symRes = Invoke-Bazel (@('test', '//:symlink_runfiles', '--test_output=errors') + $sbxFlags)
    if ($symRes.Code -eq 0 -and $symRes.Output -match 'windows-sandbox') {
        Pass 'declare_symlink backing artifact in bazel-out readable via runfiles realpath'
    } else {
        Fail 'declare_symlink backing artifact in bazel-out readable via runfiles realpath' "exit $($symRes.Code)"
        Write-Host $symRes.Output
    }

    # 7) --sandbox_block_path=<ws> must override Bazel's automatic -r <ws>\a.txt
    #    (artifact.getPath()) grant when an action reads the host workspace path
    #    directly, even though <ws>\a.txt is a more specific child of -b <ws>.
    #    Verify positive control first (unblocked direct host-path read succeeds).
    $escapedWsFile = ($ws + '\a.txt').Replace('\', '\\')
    Add-Content -LiteralPath (Join-Path $ws 'BUILD.bazel') @"
load("@rules_cc//cc:defs.bzl", "cc_binary", "cc_library", "cc_test")
load(":defs.bzl", "pm_action", "pm_dep")

genrule(
    name = "unblocked_host_src",
    srcs = ["a.txt"],
    outs = ["unblocked_host_src.out"],
    cmd_bat = "type \"$escapedWsFile\" > `$@",
)

genrule(
    name = "blocked_host_src",
    srcs = ["a.txt"],
    outs = ["blocked_host_src.out"],
    cmd_bat = "type \"$escapedWsFile\" > `$@",
)

cc_test(
    name = "cc_hermetic_test",
    srcs = ["cc_hermetic_test.cc", "good_hdr.h"],
)

cc_library(
    name = "cc_bad_hdr",
    srcs = ["cc_bad_hdr.cc"],
)

cc_binary(
    name = "pm_probe_tool",
    srcs = ["pm_probe_tool.cc"],
)

pm_dep(
    name = "pm_input",
)

pm_action(
    name = "pm_verified",
    src = ":pm_input",
)
"@
    Write-Host "-- //:unblocked_host_src under windows-sandbox (positive control, expect success)"
    $unblkRes = Invoke-Bazel (@('build', '//:unblocked_host_src') + $sbxFlags)
    Write-Host "-- //:blocked_host_src under windows-sandbox + --sandbox_block_path=<ws> (expect failure)"
    $blkRes = Invoke-Bazel (@('build', '//:blocked_host_src', "--sandbox_block_path=$ws") + $sbxFlags)
    if ($unblkRes.Code -eq 0 -and $blkRes.Code -ne 0) {
        Pass '--sandbox_block_path ancestor overrides descendant -r grant (with positive control)'
    } elseif ($unblkRes.Code -ne 0) {
        Fail '--sandbox_block_path ancestor overrides descendant -r grant (with positive control)' "positive control failed (exit $($unblkRes.Code))"
        Write-Host $unblkRes.Output
    } else {
        Fail '--sandbox_block_path ancestor overrides descendant -r grant (with positive control)' 'build unexpectedly succeeded despite --sandbox_block_path'
        Write-Host $blkRes.Output
    }

    # 8) Real MSVC cl.exe + link.exe + cc_test execution under windows-sandbox:
    #    declared header compiles, links, and passes test execution; undeclared
    #    header fails compilation with C1083 (Cannot open include file).
    Write-Host "-- //:cc_hermetic_test under windows-sandbox (real MSVC compile + link + test)"
    $ccGood = Invoke-Bazel (@('test', '//:cc_hermetic_test', '--test_output=errors') + $sbxFlags)
    if ($ccGood.Code -eq 0 -and $ccGood.Output -match 'windows-sandbox') {
        Pass 'real MSVC cc_test compiles, links, and passes under windows-sandbox'
    } else {
        Fail 'real MSVC cc_test compiles, links, and passes under windows-sandbox' "exit $($ccGood.Code)"
        Write-Host $ccGood.Output
    }

    Write-Host "-- //:cc_bad_hdr under windows-sandbox (expect MSVC C1083 on undeclared header)"
    $ccBad = Invoke-Bazel (@('build', '//:cc_bad_hdr') + $sbxFlags)
    if ($ccBad.Code -ne 0 -and $ccBad.Output -match 'C1083|Cannot open include file|No such file') {
        Pass 'real MSVC cl.exe rejects undeclared header under windows-sandbox'
    } else {
        Fail 'real MSVC cl.exe rejects undeclared header under windows-sandbox' "exit $($ccBad.Code)"
        Write-Host $ccBad.Output
    }

    # 9) Path mapping (--experimental_output_paths=strip +
    #    --experimental_windows_sandbox_path_mapping):
    #    - multi-config action (target input + exec cc_binary tool) runs inside
    #      windows-sandbox with zero config-hash leaks and zero execRoot\bazel-out\cfg
    #      directory left behind;
    #    - building the same target under `-c opt` achieves a cross-config disk-cache
    #      hit for the PathMappedProbe action.
    $pmDiskCache = Join-Path $ws 'pm_disk_cache'
    New-Item -ItemType Directory -Force -Path $pmDiskCache | Out-Null
    $pmFlags = $sbxFlags + @(
        '--experimental_output_paths=strip',
        '--experimental_windows_sandbox_path_mapping',
        "--disk_cache=$pmDiskCache"
    )
    Write-Host "-- //:pm_verified (fastbuild) under windows-sandbox + path mapping"
    $pmFast = Invoke-Bazel (@('build', '//:pm_verified', '--subcommands') + $pmFlags)
    $pmOutFile = Join-Path $ws 'bazel-bin\pm_verified.out'
    $pmContent = if (Test-Path -LiteralPath $pmOutFile) { (Get-Content -LiteralPath $pmOutFile -Raw).Trim() } else { '' }
    Push-Location $ws
    try {
        $execRootPath = ([string](& $Bazel @startup info execution_root 2>$null | Select-Object -Last 1)).Trim()
    } finally { Pop-Location }
    $cfgLeakOnDisk = ($execRootPath -and (Test-Path -LiteralPath (Join-Path $execRootPath 'bazel-out\cfg')))
    if ($pmFast.Code -eq 0 -and
        $pmFast.Output -match 'windows-sandbox' -and
        $pmContent -eq 'verified:mapped-input-payload' -and
        -not $cfgLeakOnDisk) {
        Pass 'path-mapped multi-config action executes hermetically under windows-sandbox'
    } else {
        Fail 'path-mapped multi-config action executes hermetically under windows-sandbox' "exit=$($pmFast.Code) content='$pmContent' cfgLeakOnDisk=$cfgLeakOnDisk`n$($pmFast.Output)"
    }

    Write-Host "-- //:pm_verified (-c opt) under windows-sandbox + path mapping (expect cross-config disk cache hit)"
    $pmOpt = Invoke-Bazel (@('build', '-c', 'opt', '//:pm_verified') + $pmFlags)
    Push-Location $ws
    try {
        $optBinDir = ([string](& $Bazel @startup info -c opt bazel-bin 2>$null | Select-Object -Last 1)).Trim()
    } finally { Pop-Location }
    $pmOptFull = if ($optBinDir) { Join-Path $optBinDir 'pm_verified.out' } else { '' }
    $pmOptContent = if ($pmOptFull -and (Test-Path -LiteralPath $pmOptFull)) { (Get-Content -LiteralPath $pmOptFull -Raw).Trim() } else { '' }
    if ($pmOpt.Code -eq 0 -and
        $pmOpt.Output -match '(remote|disk) cache hit' -and
        $pmOptContent -eq 'verified:mapped-input-payload') {
        Pass 'path-mapped action achieves cross-configuration (-c opt) disk cache hit'
    } else {
        Fail 'path-mapped action achieves cross-configuration (-c opt) disk cache hit' "exit=$($pmOpt.Code) content='$pmOptContent'`n$($pmOpt.Output)"
    }

    $summary = "$script:Passed passed, $script:Failed failed"
    if ($script:Failed -gt 0) { Write-Host "== FAILED: $summary =="; $exitCode = 1 }
    else { Write-Host "== OK: $summary =="; $exitCode = 0 }
}
finally {
    # Shut the throwaway Bazel server down so the output root can be removed.
    & $Bazel "--output_user_root=$OutputUserRoot" shutdown 2>&1 | Out-Null
    if (-not $KeepArtifacts) {
        Start-Sleep -Seconds 2
        Remove-Item -LiteralPath $ws -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $OutputUserRoot -Recurse -Force -ErrorAction SilentlyContinue
    } else {
        Write-Host "   (kept: workspace $ws, output root $OutputUserRoot)"
    }
}

exit $exitCode
