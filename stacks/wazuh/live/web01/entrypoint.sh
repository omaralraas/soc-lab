#!/bin/sh
# start syslog (sshd -> /var/log/auth.log), sshd and the Wazuh agent, then follow the agent log
rsyslogd
ssh-keygen -A >/dev/null 2>&1
/usr/sbin/sshd
/var/ossec/bin/wazuh-control start
exec tail -F /var/ossec/logs/ossec.log
