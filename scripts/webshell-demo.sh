#!/bin/bash
# Throwaway container demo of web shell watch (Linux container only, never the host).
docker rm -f guard-ui-shot >/dev/null 2>&1
docker run -d --name guard-ui-shot --network host -v /var/tmp/guard-bin/guard-ui:/usr/local/bin/guard:ro --entrypoint guard rust:bookworm ui --port 7421 >/dev/null
sleep 2
docker exec guard-ui-shot sh -c '
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq curl iproute2 >/dev/null 2>&1
mkdir -p /etc/guard /var/www/site/uploads
printf "purpose=website\nchannel=ntfy\ntarget=https://ntfy.invalid/guard-test\nchat=\nevents=login,port,disk,cpu,webshell\n" > /etc/guard/ui-settings
chmod 600 /etc/guard/ui-settings
echo "<?php echo 1;" > /var/www/site/index.php
echo "--- look 1 (baseline)"; guard watch --once; echo "exit=$?"
echo "<?php echo 2;" > /var/www/site/uploads/avatar.php
echo "<?php echo 3;" > /var/www/site/about.php
cp /bin/bash /usr/local/bin/php-fpm
(setsid su -s /bin/sh www-data -c "/usr/local/bin/php-fpm -c \"sh -c \\\"sleep 300\\\"; true\"" >/dev/null 2>&1 &)
sleep 2
echo "--- look 2 (new scripts + shell started by web server; sends fail on purpose)"; guard watch --once; echo "exit=$?"
echo "--- findings file"; cat /var/lib/guard/webshell-findings
echo "--- list"; guard webshell list
(while sleep 3; do guard watch --once >/dev/null 2>&1; done &) 
'
docker logs guard-ui-shot 2>&1 | grep enter
