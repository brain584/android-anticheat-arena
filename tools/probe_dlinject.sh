#!/system/bin/sh
#
# dlinject 思路在 Android/ARM64 上的可行性验证
# ------------------------------------------------------------
# dlinject 免 ptrace 热注入依赖三个读面：
#   1) /proc/<tid>/syscall  → 免 ptrace 拿到 PC / SP
#   2) /proc/<pid>/mem      → 写 shellcode（覆盖当前 PC 处的指令）
#   3) 一块「可写且可执行」的页 → shellcode 的落脚点（Android 上通常是 JIT 区）
#
# 这个脚本在 root 下逐项验证，全部通过才有移植价值。
#
# 用法：把本文件推到设备，用 root shell 执行：
#   adb push probe_dlinject.sh /data/local/tmp/
#   adb shell su -c "sh /data/local/tmp/probe_dlinject.sh com.example.crc_test"
#
PKG="${1:-com.example.crc_test}"

echo "==================== 0. 环境 ===================="
echo "kernel : $(uname -r)"
echo "arch   : $(uname -m)"
echo "target : $PKG"
echo "id     : $(id)"

PID=$(pidof "$PKG" 2>/dev/null | awk '{print $1}')
if [ -z "$PID" ]; then
  PID=$(ps -A -o PID,NAME 2>/dev/null | grep "$PKG" | awk '{print $1}' | head -1)
fi
if [ -z "$PID" ]; then
  echo "!! 目标未运行，请先启动 $PKG"
  exit 1
fi
echo "pid    : $PID"

echo
echo "==================== 1. SELinux ===================="
if command -v getenforce >/dev/null 2>&1; then
  echo "enforce: $(getenforce)"
else
  echo "enforce: $(cat /sys/fs/selinux/enforce 2>/dev/null)"
fi
echo "root ctx: $(cat /proc/self/attr/current 2>/dev/null)"
echo "tgt  ctx: $(cat /proc/$PID/attr/current 2>/dev/null)"

echo
echo "==================== 2. /proc/<pid>/syscall（拿 PC/SP）===================="
# 关键读面。走的检查是 PTRACE_MODE_READ_FSCREDS：
# DAC 侧 root 有 CAP_SYS_PTRACE 可过，SELinux 侧另算。
for T in /proc/$PID/task/*; do
  TID="${T##*/}"
  OUT=$(cat "$T/syscall" 2>&1)
  RC=$?
  if [ $RC -eq 0 ]; then
    echo "OK   tid=$TID : $OUT"
    # arm64 格式：<syscallno> <arg0..arg5> sp pc
    echo "     -> 末两个字段即 SP / PC，可用 awk 取出"
    awk '{print "     SP="$7"  PC="$8}' "$T/syscall" 2>/dev/null
    break
  else
    echo "FAIL tid=$TID : $OUT"
  fi
done

echo
echo "==================== 3. /proc/<pid>/mem（写 shellcode）===================="
# 读一页试试
if dd if=/proc/$PID/mem bs=4096 skip=0 count=1 2>/dev/null | wc -c | grep -q 4096; then
  echo "读 OK"
else
  echo "读 FAIL（首页通常不可读属正常，需按 maps 里的可读段测）"
fi

# 按 maps 找第一个可读段，验证真能读
FIRST_LINE=$(grep -m1 'r' /proc/$PID/maps 2>/dev/null)
if [ -n "$FIRST_LINE" ]; then
  A=$(echo "$FIRST_LINE" | cut -d'-' -f1)
  OFF=$(( (0x$A) / 4096 ))
  if dd if=/proc/$PID/mem bs=4096 skip=$OFF count=1 of=/dev/null 2>/dev/null; then
    echo "按 maps 段读取 OK (addr=0x$A)"
  else
    echo "按 maps 段读取 FAIL (addr=0x$A)"
  fi
fi

echo
echo "==================== 4. 可写可执行段（shellcode 落脚点）===================="
# dlinject 要在「PC 所在页」写代码，所以必须存在 rwx 区域。
WX=$(grep -E '^[0-9a-f]+-[0-9a-f]+ rwx' /proc/$PID/maps 2>/dev/null)
if [ -n "$WX" ]; then
  echo "找到 rwx 段："
  echo "$WX" | head -20
  echo "$WX" | wc -l | awk '{print "共 "$1" 段"}'
else
  echo "未找到 rwx 段 —— 需要找 JIT 区域，或先让目标产生 JIT 代码"
fi

echo
echo "==================== 5. 目标架构（决定 shellcode）===================="
grep -m1 'libc.so' /proc/$PID/maps 2>/dev/null
ls -l /proc/$PID/exe 2>/dev/null

echo
echo "==================== 结论提示 ===================="
echo "第 2 节全部 OK  -> dlinject 的核心读面可用，ARM64 移植有基础"
echo "第 2 节 FAIL    -> SELinux 拦住了 /proc/pid/syscall，整条路需另找读面"
echo "第 4 节有 rwx   -> shellcode 有落脚点；否则要等 JIT 或另想办法"
