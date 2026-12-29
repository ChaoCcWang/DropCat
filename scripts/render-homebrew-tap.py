#!/usr/bin/env python3
"""Render Homebrew Tap files (Formula/dropcat.rb, Casks/dropcat.rb, README.md)
for DropCat's own Tap (e.g. ChaoCcWang/homebrew-dropcat).

Default `brew install <owner>/dropcat/dropcat` installs the Formula:
  headless Runtime Core (dropcatd) + CLI (dropcat) + dynamic Web UI (web-ui/)
  managed as a per-user LaunchAgent via `brew services start dropcat`.

Explicit `brew install --cask <owner>/dropcat/dropcat` installs the native
macOS desktop application (`DropCat.app`).
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+(\.[0-9]+)?([+-][0-9A-Za-z.-]+)?$")


def validate_sha256(name: str, value: str | None) -> str | None:
    if value is None or value == "":
        return None
    clean = value.strip().lower()
    if not SHA256_RE.match(clean):
        raise SystemExit(f"Error: invalid SHA-256 for {name}: {value!r}")
    return clean


def parse_checksum_file(path: pathlib.Path) -> dict[str, str]:
    mapping: dict[str, str] = {}
    if not path.is_file():
        return mapping
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and SHA256_RE.match(parts[0].lower()):
            filename = parts[-1].lstrip("*")
            mapping[filename] = parts[0].lower()
    return mapping


def render_formula(
    *,
    repo: str,
    version: str,
    tag: str,
    macos_sha256: str,
    linux_x86_64_sha256: str | None,
    linux_aarch64_sha256: str | None,
    tap_owner: str,
) -> str:
    base_url = f"https://github.com/{repo}/releases/download/{tag}"
    lines: list[str] = [
        "class Dropcat < Formula",
        '  desc "Headless LAN E2E encrypted chat Runtime Core, CLI, and Web UI"',
        f'  homepage "https://github.com/{repo}"',
        f'  version "{version}"',
        '  license any_of: ["MIT", "Apache-2.0"]',
        "",
        "  on_macos do",
        f'    url "{base_url}/dropcat-runtime-{version}-macos-universal.tar.gz"',
        f'    sha256 "{macos_sha256}"',
        "  end",
    ]

    if linux_x86_64_sha256 or linux_aarch64_sha256:
        lines.append("")
        lines.append("  on_linux do")
        if linux_aarch64_sha256:
            lines.extend(
                [
                    "    on_arm do",
                    f'      url "{base_url}/dropcat-runtime-{version}-linux-aarch64.tar.gz"',
                    f'      sha256 "{linux_aarch64_sha256}"',
                    "    end",
                ]
            )
        if linux_x86_64_sha256:
            lines.extend(
                [
                    "    on_intel do",
                    f'      url "{base_url}/dropcat-runtime-{version}-linux-x86_64.tar.gz"',
                    f'      sha256 "{linux_x86_64_sha256}"',
                    "    end",
                ]
            )
        lines.append("  end")

    lines.extend(
        [
            "",
            "  def install",
            '    bin.install "bin/dropcatd", "bin/dropcat"',
            '    (pkgshare/"web-ui").install Dir["share/dropcat/web-ui/*"]',
            "  end",
            "",
            "  service do",
            '    run [opt_bin/"dropcatd", "--web-ui-dir", opt_pkgshare/"web-ui"]',
            "    keep_alive successful_exit: false",
            "    process_type :background",
            '    log_path var/"log/dropcatd.log"',
            '    error_log_path var/"log/dropcatd.err.log"',
            "  end",
            "",
            "  def caveats",
            "    <<~EOS",
            "      启动后台 Runtime Core（请以当前普通用户运行，切勿使用 sudo）：",
            "        brew services start dropcat",
            "",
            "      查看运行状态或一键打开浏览器 Web 端：",
            "        dropcat status",
            "        dropcat web open",
            "",
            "      如需安装原生 macOS 桌面应用（Cask）：",
            f"        brew install --cask {tap_owner}/dropcat/dropcat",
            "    EOS",
            "  end",
            "",
            "  test do",
            '    assert_match version.to_s, shell_output("#{bin}/dropcat --version")',
            '    assert_match version.to_s, shell_output("#{bin}/dropcatd --version")',
            '    assert_path_exists pkgshare/"web-ui/index.html"',
            "  end",
            "end",
            "",
        ]
    )
    return "\n".join(lines)


def render_cask(*, repo: str, version: str, dmg_sha256: str) -> str:
    return (
        'cask "dropcat" do\n'
        f'  version "{version}"\n'
        f'  sha256 "{dmg_sha256}"\n'
        "\n"
        f'  url "https://github.com/{repo}/releases/download/v#{{version}}/DropCat-#{{version}}-macOS-universal.dmg"\n'
        '  name "抛猫"\n'
        '  name "DropCat"\n'
        '  desc "LAN end-to-end encrypted chat, file transfer, and group desktop app"\n'
        f'  homepage "https://github.com/{repo}"\n'
        "\n"
        '  depends_on macos: :ventura\n'
        "\n"
        '  app "DropCat.app"\n'
        "\n"
        "  zap trash: [\n"
        '    "~/Library/Application Support/DropCat",\n'
        '    "~/Library/Logs/DropCat",\n'
        '    "~/Library/Preferences/com.dropcat.desktop.plist",\n'
        "  ]\n"
        "end\n"
    )


def render_readme(*, repo: str, tap_owner: str) -> str:
    return f"""# Homebrew Tap for 抛猫（DropCat）

官方仓库：<https://github.com/{repo}>

## 默认安装：无界面 Runtime Core + CLI + Web（Formula）

```bash
brew tap {tap_owner}/dropcat
brew install dropcat
```

或一条命令直接安装：

```bash
brew install {tap_owner}/dropcat/dropcat
```

> Homebrew 7+ 首次从第三方 Tap 安装或加载 Cask 时，若提示未受信任的 Tap，先执行一次 `brew trust {tap_owner.lower()}/dropcat`。

启动用户态后台服务并打开浏览器端（**切勿使用 `sudo`**）：

```bash
brew services start dropcat
dropcat status
dropcat web open
```

## 可选安装：原生 macOS 桌面应用（Cask）

```bash
brew install --cask {tap_owner}/dropcat/dropcat
# 若此前已手动安装过 /Applications/DropCat.app，加 --force 改由 Cask 接管：
brew install --cask --force {tap_owner}/dropcat/dropcat
```

## 升级

```bash
brew update
brew upgrade dropcat
# 若安装了桌面端：
brew upgrade --cask dropcat
```
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Render Homebrew Tap Formula and Cask for DropCat.")
    parser.add_argument("--version", required=True, help="Release version without leading v (e.g. 0.1.22)")
    parser.add_argument("--tag", default="", help="Release tag (default: v<version>)")
    parser.add_argument("--repo", default="ChaoCcWang/DropCat", help="Source GitHub repository owner/name")
    parser.add_argument("--tap-owner", default="", help="Homebrew tap GitHub owner (default: owner from --repo)")
    parser.add_argument("--out-dir", required=True, type=pathlib.Path, help="Output directory (Tap repository root)")
    parser.add_argument("--runtime-sums", type=pathlib.Path, help="Optional SHA256SUMS-runtime.txt file")
    parser.add_argument("--macos-sums", type=pathlib.Path, help="Optional macOS SHA256SUMS.txt file (for DMG Cask)")
    parser.add_argument("--macos-sha256", default="", help="SHA-256 of macos-universal runtime tarball")
    parser.add_argument("--linux-x86-64-sha256", default="", help="SHA-256 of linux-x86_64 runtime tarball")
    parser.add_argument("--linux-aarch64-sha256", default="", help="SHA-256 of linux-aarch64 runtime tarball")
    parser.add_argument("--dmg-sha256", default="", help="SHA-256 of DropCat-<ver>-macOS-universal.dmg")
    parser.add_argument("--formula-only", action="store_true", help="Only render Formula/dropcat.rb")
    parser.add_argument("--cask-only", action="store_true", help="Only render Casks/dropcat.rb")
    parser.add_argument("--write-readme", action="store_true", help="Also write/update README.md in --out-dir")
    args = parser.parse_args()

    version = args.version.lstrip("v").strip()
    if not VERSION_RE.match(version):
        raise SystemExit(f"Error: invalid version: {args.version!r}")
    tag = args.tag.strip() or f"v{version}"
    tap_owner = args.tap_owner.strip() or args.repo.split("/", 1)[0]

    runtime_sums = parse_checksum_file(args.runtime_sums) if args.runtime_sums else {}
    macos_sums = parse_checksum_file(args.macos_sums) if args.macos_sums else {}

    macos_sha = validate_sha256(
        "macos-sha256",
        args.macos_sha256 or runtime_sums.get(f"dropcat-runtime-{version}-macos-universal.tar.gz"),
    )
    linux_x64_sha = validate_sha256(
        "linux-x86-64-sha256",
        args.linux_x86_64_sha256 or runtime_sums.get(f"dropcat-runtime-{version}-linux-x86_64.tar.gz"),
    )
    linux_arm64_sha = validate_sha256(
        "linux-aarch64-sha256",
        args.linux_aarch64_sha256 or runtime_sums.get(f"dropcat-runtime-{version}-linux-aarch64.tar.gz"),
    )
    dmg_sha = validate_sha256(
        "dmg-sha256",
        args.dmg_sha256 or macos_sums.get(f"DropCat-{version}-macOS-universal.dmg"),
    )

    out_dir: pathlib.Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    wrote: list[pathlib.Path] = []

    if not args.cask_only:
        if not macos_sha:
            raise SystemExit("Error: --macos-sha256 (or --runtime-sums containing macos-universal tarball) is required to render Formula.")
        formula_dir = out_dir / "Formula"
        formula_dir.mkdir(parents=True, exist_ok=True)
        formula_path = formula_dir / "dropcat.rb"
        formula_path.write_text(
            render_formula(
                repo=args.repo,
                version=version,
                tag=tag,
                macos_sha256=macos_sha,
                linux_x86_64_sha256=linux_x64_sha,
                linux_aarch64_sha256=linux_arm64_sha,
                tap_owner=tap_owner,
            ),
            encoding="utf-8",
        )
        wrote.append(formula_path)

    if not args.formula_only and dmg_sha:
        casks_dir = out_dir / "Casks"
        casks_dir.mkdir(parents=True, exist_ok=True)
        cask_path = casks_dir / "dropcat.rb"
        cask_path.write_text(
            render_cask(repo=args.repo, version=version, dmg_sha256=dmg_sha),
            encoding="utf-8",
        )
        wrote.append(cask_path)
    elif args.cask_only and not dmg_sha:
        raise SystemExit("Error: --cask-only requires --dmg-sha256 (or --macos-sums containing the universal DMG).")

    if args.write_readme:
        readme_path = out_dir / "README.md"
        readme_path.write_text(render_readme(repo=args.repo, tap_owner=tap_owner), encoding="utf-8")
        wrote.append(readme_path)

    for p in wrote:
        print(f"Rendered: {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
