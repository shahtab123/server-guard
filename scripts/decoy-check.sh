#!/bin/bash
docker exec guard-ui-shot sh -c '
sleep 12
echo "--- decoy files left:"; ls /root/.env.backup /root/.aws/credentials.bak /root/.ssh/id_rsa.old /root/db-password.txt /var/www/.env.bak 2>&1 | head
echo "--- 11434 listening:"; ss -tln | grep -c 11434
echo "--- trap process:"; ps -eo user,args | grep trap-serve | grep -v grep | wc -l
'
