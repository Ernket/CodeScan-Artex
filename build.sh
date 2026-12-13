#!/usr/bin/env bash
# ARTEX cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   ARTEX_TARGET_OS=linux             One target OS in single-target mode.
#   ARTEX_TARGET_ARCH=amd64           One target arch in single-target mode.
#   ARTEX_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   ARTEX_BUILD_VERSION=v0.4.0        Version embedded in the binary and archive name.
#   ARTEX_OUTPUT=/path/to/artex       Explicit binary path in single-target mode.
#   ARTEX_OUTPUT_DIR=dist             Directory for default binary paths.
#   ARTEX_PACKAGE=1                   Create a zip archive for each target.
#   ARTEX_PACKAGE_DIR=dist            Directory for release archives.
#   ARTEX_COMPRESS=off                UPX mode: off, auto, or required.
#   ARTEX_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   ARTEX_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   ARTEX_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   ARTEX_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
用法：
  ./build.sh                         编译当前系统当前架构
  ./build.sh --target linux/amd64   编译一个指定目标
  ./build.sh --release               编译并打包全部支持的目标

选项：
  --release              构建 Linux、macOS、Windows 的 amd64/arm64 目标并生成 zip
  --target OS/ARCH       设置单个目标，例如 windows/amd64
  --upx                  强制使用 UPX 压缩二进制（可能影响部分 Linux 环境兼容性）
  --no-compress          不使用 UPX，仅使用 Go linker 裁剪并压缩 zip
  --help                 显示帮助

多目标列表可通过 ARTEX_TARGETS 覆盖，例如：
  ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release

打包（ARTEX_PACKAGE=1 / --release）默认把内置 semgrep 运行时一起塞进 zip，
使目标机器不需要 Python、也不需要安装 semgrep。相关环境变量：
  ARTEX_SEMGREP_BUNDLE=0        关闭内置（离线打包，或想减小包体积）
  ARTEX_SEMGREP_VERSION=1.157.0 内置引擎版本（见 semgrep/bundle/requirements.txt）
  ARTEX_PYTHON_VERSION=3.12.16  内置 CPython（python-build-standalone）
  ARTEX_PBS_TAG=20261211        python-build-standalone 的发布标记
  ARTEX_SEMGREP_CACHE=.semgrep-bundle-cache  下载缓存目录
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
ARTEX_RELEASE="${ARTEX_RELEASE:-0}"
ARTEX_COMPRESS="${ARTEX_COMPRESS:-off}"
ARTEX_PACKAGE="${ARTEX_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      ARTEX_RELEASE=1
      ARTEX_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target 需要 OS/ARCH 参数"
      target_arg="$2"
      case "$target_arg" in
        */*)
          ARTEX_TARGET_OS="${target_arg%%/*}"
          ARTEX_TARGET_ARCH="${target_arg##*/}"
          ARTEX_TARGETS="$target_arg"
          ;;
        *) die "目标必须是 OS/ARCH，例如 linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      ARTEX_COMPRESS=0
      shift
      ;;
    --upx)
      ARTEX_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "未知参数：$1（使用 --help 查看用法）" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "未检测到 Go（项目需要 Go 1.26 或更高版本）"

ARTEX_GOSUMDB="${ARTEX_GOSUMDB:-sum.golang.org}"
# 版本号在此维护，发版时改这一处。刻意不再回退到 `git describe`：非 tag 构建会得到
# "2.3.0-1-g6e61f64-dirty" 这类脏值，而 selfupdate.parseVersion 只认纯净三段式，
# 脏值会被判为不可比较、一键更新直接禁用。显式传入 ARTEX_BUILD_VERSION 仍可覆盖。
ARTEX_BUILD_VERSION="${ARTEX_BUILD_VERSION:-0.4.0}"
# Release tags are commonly passed as v0.4.0; keep the binary version consistent.
ARTEX_BUILD_VERSION="${ARTEX_BUILD_VERSION#v}"
ARTEX_OUTPUT_DIR="${ARTEX_OUTPUT_DIR:-dist}"
ARTEX_PACKAGE_DIR="${ARTEX_PACKAGE_DIR:-$ARTEX_OUTPUT_DIR}"
ARTEX_UPX_ARGS="${ARTEX_UPX_ARGS:---best --lzma}"

# ---- 内置 semgrep 运行时 ---------------------------------------------------
# 发布包要能在没有任何环境的机器上直接跑：宿主机没有 Python、没有 semgrep 时，
# 平台仍然要有「扫描线索」。做法是把 CPython（python-build-standalone）+ 一组
# 钉死的 wheel 放进包内的 semgrep/ 目录，Go 侧从可执行文件旁边解析（见
# semgrep/semgrep.go 的 ResolveRunner）。
#
# 这些变量都可以覆盖；离线打包时用 ARTEX_SEMGREP_BUNDLE=0 关闭，包会退回
# 「宿主机自己装 semgrep」的旧行为。
ARTEX_SEMGREP_BUNDLE="${ARTEX_SEMGREP_BUNDLE:-}"
ARTEX_SEMGREP_VERSION="${ARTEX_SEMGREP_VERSION:-1.157.0}"
ARTEX_PYTHON_VERSION="${ARTEX_PYTHON_VERSION:-3.12.16}"
ARTEX_PBS_TAG="${ARTEX_PBS_TAG:-20261211}"
ARTEX_PYWIN32_VERSION="${ARTEX_PYWIN32_VERSION:-311}"
ARTEX_SEMGREP_CACHE="${ARTEX_SEMGREP_CACHE:-.semgrep-bundle-cache}"
ARTEX_BUNDLE_DIR="${ARTEX_BUNDLE_DIR:-build/semgrep}"
PYTHON_BIN="${ARTEX_PYTHON_BIN:-python3}"

if [ "${ARTEX_RELEASE}" = "1" ]; then
  ARTEX_TARGETS="${ARTEX_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  ARTEX_TARGET_OS="${ARTEX_TARGET_OS:-$(GOSUMDB="$ARTEX_GOSUMDB" go env GOOS)}"
  ARTEX_TARGET_ARCH="${ARTEX_TARGET_ARCH:-$(GOSUMDB="$ARTEX_GOSUMDB" go env GOARCH)}"
  ARTEX_TARGETS="${ARTEX_TARGETS:-${ARTEX_TARGET_OS}/${ARTEX_TARGET_ARCH}}"
fi

# 打包默认带上 semgrep 运行时（"完整包"）；只编译不打包时默认不带，避免为一次
# 本地编译下载几百 MB。显式设置 ARTEX_SEMGREP_BUNDLE=0/1 优先。
if [ -z "$ARTEX_SEMGREP_BUNDLE" ]; then
  if [ "$ARTEX_PACKAGE" = "1" ]; then
    ARTEX_SEMGREP_BUNDLE=1
  else
    ARTEX_SEMGREP_BUNDLE=0
  fi
fi
if [ "$ARTEX_SEMGREP_BUNDLE" = "1" ] && [ "$ARTEX_PACKAGE" != "1" ]; then
  warn "ARTEX_SEMGREP_BUNDLE=1 但没有打包（ARTEX_PACKAGE=0），内置运行时会随编译产物一起被丢弃"
fi

if [ "${ARTEX_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "ARTEX_SKIP_FRONTEND=1 但 server/webui/dist 不存在"
else
  command -v npm >/dev/null 2>&1 || die "未检测到 npm（前端静态构建需要 Node.js/npm）"
  command -v rsync >/dev/null 2>&1 || die "未检测到 rsync"
  info "构建前端静态资源"
  if [ "${ARTEX_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "同步前端资源到 server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$ARTEX_COMPRESS" in
    0|off|false|none)
      info "跳过 UPX：$binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "ARTEX_COMPRESS 必须是 off、auto 或 required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$ARTEX_COMPRESS" = "required" ]; then
      die "ARTEX_COMPRESS=required 但未检测到 upx"
    fi
    warn "未检测到 upx，保留 linker 压缩结果：$binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$ARTEX_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$ARTEX_COMPRESS" = "required" ]; then
      die "UPX 压缩失败：$binary"
    fi
    warn "UPX 不支持该目标格式，保留未压缩二进制：$binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX 压缩完成：$binary (${before} -> ${after} bytes)"
}

# semgrep 内置运行时：目标平台 → pip wheel 平台标签 / CPython 构建三元组。
# 两者不是一一对应的，所以写成两张表；未列出的目标直接报错，而不是静默发出一份
# 缺引擎的"完整包"。
semgrep_pip_platform() {
  case "$1/$2" in
    linux/amd64)   echo manylinux2014_x86_64 ;;
    linux/arm64)   echo manylinux2014_aarch64 ;;
    darwin/amd64)  echo macosx_10_14_x86_64 ;;
    darwin/arm64)  echo macosx_11_0_arm64 ;;
    windows/amd64) echo win_amd64 ;;
    *) return 1 ;;
  esac
}

semgrep_python_triple() {
  case "$1/$2" in
    linux/amd64)   echo x86_64-unknown-linux-gnu ;;
    linux/arm64)   echo aarch64-unknown-linux-gnu ;;
    darwin/amd64)  echo x86_64-apple-darwin ;;
    darwin/arm64)  echo aarch64-apple-darwin ;;
    windows/amd64) echo x86_64-pc-windows-msvc ;;
    *) return 1 ;;
  esac
}

fetch_file() { # $1=url $2=dest
  [ -f "$2" ] && return 0
  command -v curl >/dev/null 2>&1 \
    || die "内置 semgrep 需要 curl 下载运行时；离线打包用 ARTEX_SEMGREP_BUNDLE=0"
  info "下载 $(basename "$2")"
  mkdir -p "$(dirname "$2")"
  # 先写 .part 再改名：中断的下载不能被下一次当成完整文件复用。
  curl -fL --retry 3 --retry-delay 2 -o "$2.part" "$1"
  mv "$2.part" "$2"
}

# stage_semgrep 把目标平台的 CPython + semgrep 依赖铺进 $3，供 package_binary 原样拷进包。
stage_semgrep() { # $1=goos $2=goarch $3=dest
  goos="$1"; goarch="$2"; dest="$3"
  platform="$(semgrep_pip_platform "$goos" "$goarch")" \
    || die "内置 semgrep 不支持目标 $goos/$goarch；用 ARTEX_SEMGREP_BUNDLE=0 关闭"
  triple="$(semgrep_python_triple "$goos" "$goarch")"
  pyver="${ARTEX_PYTHON_VERSION%.*}"
  abi="cp$(printf %s "$pyver" | tr -d '.')"

  command -v "$PYTHON_BIN" >/dev/null 2>&1 \
    || die "内置 semgrep 需要 $PYTHON_BIN + pip（或用 ARTEX_PYTHON_BIN 指定）"
  command -v unzip >/dev/null 2>&1 || die "内置 semgrep 需要 unzip"

  rm -rf "$dest"
  mkdir -p "$dest"

  # 1) 解释器。python-build-standalone 的 install_only 包解出来就是 python/。
  py_tar="$ARTEX_SEMGREP_CACHE/cpython-${ARTEX_PYTHON_VERSION}+${ARTEX_PBS_TAG}-${triple}-install_only.tar.gz"
  fetch_file "https://github.com/astral-sh/python-build-standalone/releases/download/${ARTEX_PBS_TAG}/cpython-${ARTEX_PYTHON_VERSION}+${ARTEX_PBS_TAG}-${triple}-install_only.tar.gz" "$py_tar"
  tar -xzf "$py_tar" -C "$dest"

  # 2) wheel。--no-deps + 钉死的清单：pip 解析依赖时按【打包机】评估环境标记
  #    （pywin32 的 sys_platform == "win32" 在 ubuntu 上为 false），交叉打 Windows
  #    包会静默漏装 pywin32 的两个 DLL。
  #
  #    缓存键必须带上 Python 版本与 ABI：wheel 是 cp312-abi3 这类按解释器编译的产物，
  #    只按平台+semgrep 版本分桶的话，按文档把 ARTEX_PYTHON_VERSION 提到 3.13 之后会
  #    复用上一批 cp312 的 wheel，解到 cp313 的 site-packages 里，编译扩展直接导入失败
  #    ——现象出现在用户的机器上，而打包机一切正常。
  whl_dir="$ARTEX_SEMGREP_CACHE/wheels-${platform}-py${pyver}-${abi}-semgrep${ARTEX_SEMGREP_VERSION}"
  mkdir -p "$whl_dir"
  # 用「完成标记」而不是「目录非空」判断缓存：pip download 是边下边写，中途失败
  # （网络抖动、某个 wheel 404）会留下一个非空的半成品目录。按非空判断，这个残缺
  # 缓存就永久生效了 —— 打出来的包在用户机器上才报 ImportError，而打包机一切正常。
  if [ ! -f "$whl_dir/.complete" ]; then
    rm -f "$whl_dir"/*.whl
    info "下载 semgrep ${ARTEX_SEMGREP_VERSION} 运行时依赖（${platform}）"
    "$PYTHON_BIN" -m pip download --no-deps --only-binary=:all: \
      --platform "$platform" --python-version "$pyver" \
      --implementation cp --abi "$abi" \
      -r semgrep/bundle/requirements.txt -d "$whl_dir"
    if [ "$goos" = "windows" ]; then
      # pywin32 只在 Windows 上需要，因此不在共享清单里（见 requirements.txt 说明）。
      "$PYTHON_BIN" -m pip download --no-deps --only-binary=:all: \
        --platform win_amd64 --python-version "$pyver" \
        --implementation cp --abi "$abi" \
        "pywin32==${ARTEX_PYWIN32_VERSION}" -d "$whl_dir"
    fi
    touch "$whl_dir/.complete"
  fi

  # 3) 解到解释器自己的 site-packages：.pth（pywin32 的 DLL 路径）只有放在真正的
  #    site 目录里才会被处理。
  if [ "$goos" = "windows" ]; then
    site="$dest/python/Lib/site-packages"
  else
    site="$dest/python/lib/python${pyver}/site-packages"
  fi
  mkdir -p "$site"
  for whl in "$whl_dir"/*.whl; do
    unzip -q -o "$whl" -d "$site"
  done
  # wheel 顶层若是 <name>.data/purelib|platlib，内容要提到 site-packages 根，否则
  # semgrep 会停在 semgrep-1.157.0.data/purelib/ 下，import 直接失败。
  for data in "$site"/*.data; do
    [ -d "$data" ] || continue
    for sub in purelib platlib; do
      if [ -d "$data/$sub" ]; then cp -R "$data/$sub/." "$site/"; fi
    done
    rm -rf "$data"
  done

  # 3.5) 铺完之后自检：semgrep 是纯 python + 一个原生 core，两者缺一个都会让包
  #      "看起来完整、实际扫不了" —— 前者 import 就失败，后者每条规则都报 core error。
  [ -f "$site/semgrep/console_scripts/pysemgrep.py" ] \
    || die "semgrep 没铺到 $site（wheel 布局变了？见 build.sh 的 .data/purelib 处理）"
  if [ ! -f "$site/semgrep/bin/semgrep-core" ] && [ ! -f "$site/semgrep/bin/semgrep-core.exe" ]; then
    die "内置运行时缺 semgrep-core（能 import、但扫描一条都不会成功）"
  fi
  # Go 侧只判断解释器"存在且不是目录"（bundledRunnerAt 不看 exec 位），所以这里的
  # 可执行位必须由打包保证：丢了它，用户机器上是 exec: permission denied，而不是
  # 优雅地退回 PATH 上的 semgrep。
  if [ "$goos" != "windows" ]; then
    chmod +x "$dest/python/bin/python3" 2>/dev/null || true
  fi

  # 4) 运行期用不到、但很占体积的东西去掉：
  #    - Windows 的 .pdb 调试符号（40 个文件，约 80MB）
  #    - python-build-standalone 自带的 pip（约 11MB，扫描不需要装包）
  find "$dest/python" -name "*.pdb" -delete 2>/dev/null || true
  rm -rf "$site/pip"

  # 5) 许可证与版本：semgrep 是 LGPL-2.1-or-later，随包分发必须带原文。
  #    注意 wheel 里【没有】许可证文件（1.157 的 dist-info 只有 METADATA / WHEEL /
  #    entry_points / top_level / RECORD），所以原文取自仓库里按版本存的那份；
  #    将来 wheel 若带上，优先用 wheel 里的（它与二进制严格同版本）。
  lic="$(ls "$site"/semgrep-*.dist-info/licenses/LICENSE* 2>/dev/null | head -n 1 || true)"
  if [ -z "$lic" ] && [ -f semgrep/bundle/LICENSE.semgrep.txt ]; then
    lic="semgrep/bundle/LICENSE.semgrep.txt"
  fi
  if [ -n "$lic" ]; then
    cp "$lic" "$dest/LICENSE.semgrep"
  else
    warn "缺少 semgrep 许可证原文：LGPL-2.1 要求随二进制分发许可证文本"
  fi
  if [ -f "$dest/python/LICENSE.txt" ]; then cp "$dest/python/LICENSE.txt" "$dest/LICENSE.python"; fi
  {
    echo "semgrep=${ARTEX_SEMGREP_VERSION}"
    echo "python=${ARTEX_PYTHON_VERSION}"
    echo "python-build-standalone=${ARTEX_PBS_TAG}"
    echo "platform=${goos}/${goarch}"
  } > "$dest/VERSION"

  ok "内置 semgrep 运行时：$dest（$(du -sh "$dest" 2>/dev/null | cut -f1)）"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="codescan-artex-${ARTEX_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${ARTEX_PACKAGE_DIR}/${package_name}"
  archive="${ARTEX_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "打包需要 zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # 内置运行时：Go 侧从可执行文件同级找 semgrep/python/（见 semgrep.ResolveRunner）。
  if [ "$ARTEX_SEMGREP_BUNDLE" = "1" ] && [ -d "$ARTEX_BUNDLE_DIR/${goos}-${goarch}" ]; then
    cp -R "$ARTEX_BUNDLE_DIR/${goos}-${goarch}" "$package_root/semgrep"
  fi
  # 守护启动脚本是正式入口：页面上的一键更新要靠它在进程退出后重新拉起，
  # 直接跑 artex 本体的话更新完就再也起不来了。按目标系统只带对应的那一份。
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  # 内置 CFR 的 MIT 许可证：jar 已编进二进制，许可证必须随包分发。
  if [ -f javadeps/tools/CFR-LICENSE.txt ]; then
    cp javadeps/tools/CFR-LICENSE.txt "$package_root/CFR-LICENSE.txt"
  fi
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$ARTEX_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release 压缩包：$archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "无效目标：$target（必须是 OS/ARCH）" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "不支持的系统：$goos（支持 linux、darwin、windows）" ;;
  esac

  binary_name="codescan-artex"
  [ "$goos" = "windows" ] && binary_name="codescan-artex.exe"
  if [ -n "${ARTEX_OUTPUT:-}" ] && [ "$ARTEX_RELEASE" != "1" ]; then
    output="$ARTEX_OUTPUT"
  else
    output="${ARTEX_OUTPUT_DIR}/codescan-artex-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "编译 ${goos}/${goarch}，版本 ${ARTEX_BUILD_VERSION}"
  GOSUMDB="$ARTEX_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${ARTEX_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/artex

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$ARTEX_SEMGREP_BUNDLE" = "1" ] && [ "$ARTEX_PACKAGE" = "1" ]; then
    stage_semgrep "$goos" "$goarch" "$ARTEX_BUNDLE_DIR/${goos}-${goarch}"
  fi
  if [ "$ARTEX_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "编译完成：$output"
}

write_checksums() {
  [ "$ARTEX_PACKAGE" = "1" ] || return 0
  checksum_file="$ARTEX_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$ARTEX_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$ARTEX_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "未检测到 sha256sum 或 shasum，跳过 SHA256SUMS"
    return 0
  fi
  ok "校验文件：$checksum_file"
}

mkdir -p "$ARTEX_OUTPUT_DIR"
if [ "$ARTEX_PACKAGE" = "1" ]; then mkdir -p "$ARTEX_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$ARTEX_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "ARTEX_TARGETS 不能为空"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$ARTEX_PACKAGE" = "1" ]; then
  write_checksums
  info "Release 包已生成于：$ARTEX_PACKAGE_DIR"
fi
