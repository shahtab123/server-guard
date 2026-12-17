#!/bin/bash
docker exec guard-ui-shot sh -c '
echo "--- uploads"; ls -l /var/www/site/uploads
echo "--- avatar"; cat /var/www/site/uploads/avatar.php
echo "--- perms"; stat -c "%a %U" /var/www/site/uploads/avatar.php
echo "--- quarantine"; ls -la /var/lib/guard/quarantine; cat /var/lib/guard/quarantine/index
'
