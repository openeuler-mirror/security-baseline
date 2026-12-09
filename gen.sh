#!/bin/bash
# security-baseline 源码 tar 包生成脚本(供 rpmbuild 使用)
#
# 与旧版差异(0.1.1-10 起):
#   旧版只打 security-baseline/ 子目录, 漏 unit/doc/README 等仓库根文件,
#   导致 spec %install 找不到源文件编包失败。
#   本脚本从仓库根组装完整源码树到临时目录, 再打包, 保证 spec 引用的
#   所有源文件(unit/doc/examples/README/Makefile/spec)都在 tarball 里。
#
# tarball 结构(顶层目录 = security-baseline/, 与 %{name} 一致):
#   security-baseline/
#     security-baseline/          # Python 源码(4 子包 sb_base/sb_extra/sb_improve/sb_site)
#     doc/                        # 文档与示例模板
#     security-baseline.spec      # RPM spec
#     Makefile README.md ...      # 构建与说明文件
#     systemd/*.service *.timer # systemd 单元

set -e

cd "$(dirname "$0")"
TOP_DIR="security-baseline"
TARBALL="${TOP_DIR}-0.1.1.tar.gz"
TMPDIR=$(mktemp -d /tmp/sb-tar-XXXXXX)
trap 'rm -rf "$TMPDIR"' EXIT

echo "==> 组装源码树到临时目录: $TMPDIR/$TOP_DIR"
mkdir -p "$TMPDIR/$TOP_DIR"

# rsync 组装: 包含仓库根全部构建/打包/文档所需文件, 排除缓存/版本控制/运行时目录
rsync -a \
  --exclude='.git' \
  --exclude='.github' \
  --exclude='.gitlab' \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  --exclude='*.pyo' \
  --exclude='.pytest_cache' \
  --exclude='.mypy_cache' \
  --exclude='repo.openeuler.org' \
  --exclude='old' \
  --exclude='back' \
  --exclude='logs' \
  --exclude='data' \
  --exclude='.gitcode_alt_pr_state.json' \
  --exclude='security-baseline.cfg' \
  --exclude='*.tar.gz' \
  --exclude='tests/__pycache__' \
  ./ "$TMPDIR/$TOP_DIR/"

echo "==> 打包: $TARBALL"
tar -zcf "$TARBALL" -C "$TMPDIR" "$TOP_DIR"

echo "==> 校验 tarball 顶层结构与关键文件"
tar -tf "$TARBALL" | head -5
echo "..."
for f in \
  "$TOP_DIR/security-baseline/sb_base/cli/main.py" \
  "$TOP_DIR/security-baseline/sb_extra/account_fixed_ext.py" \
  "$TOP_DIR/security-baseline/sb_improve/sysadmin.py" \
  "$TOP_DIR/security-baseline/sb_site/web_api.py" \
  "$TOP_DIR/security-baseline/security-baseline-launcher" \
  "$TOP_DIR/security-baseline.spec" \
  "$TOP_DIR/systemd/security-baseline.service" \
  "$TOP_DIR/systemd/security-baseline-check.timer" \
  "$TOP_DIR/systemd/security-baseline-schedule.timer" \
  "$TOP_DIR/doc/examples/items.d/custom-ssh-banner.json" \
  "$TOP_DIR/doc/declarative-template.md" \
  "$TOP_DIR/README.md" \
  "$TOP_DIR/Makefile"; do
  if tar -tf "$TARBALL" | grep -qF "$f"; then
    echo "  ✓ $f"
  else
    echo "  ✗ 缺失: $f"
    exit 1
  fi
done

echo "==> 完成: $TARBALL (大小: $(du -h "$TARBALL" | cut -f1))"
echo "    可用于: rpmbuild -ba $TOP_DIR.spec --define \"_sourcedir \$(pwd)\""
