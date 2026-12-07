#!/system/bin/sh
# 以 root 启动 frida-server，并保持 root 会话存活
setsid /data/local/tmp/fs -l 0.0.0.0:27042 > /data/local/tmp/fs.log 2>&1 &
sleep 900
