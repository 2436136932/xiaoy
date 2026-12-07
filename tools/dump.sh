#!/system/bin/sh
# 等游戏起来、等它登录完，然后把内存里的可打印字符串导出来（root 下运行）
PKG=com.popcap.pvz2cthdbk
for i in $(seq 1 150); do
  P=$(pidof $PKG)
  [ -n "$P" ] && break
  sleep 2
done
echo "seen pid=$P"
sleep 130
P=$(pidof $PKG)
echo "dump pid=$P"
if [ -z "$P" ]; then echo "no game pid"; exit 2; fi
/data/local/tmp/strdump $P /data/local/tmp/strs.txt 10 300
ls -l /data/local/tmp/strs.txt
echo "done"
