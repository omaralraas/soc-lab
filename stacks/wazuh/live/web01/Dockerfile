# "WEB-01" for the live Wazuh lab: Ubuntu + OpenSSH + a web folder + the Wazuh agent.
FROM ubuntu:22.04
ARG WAZUH_VERSION=4.14.11-1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server rsyslog iptables curl gnupg ca-certificates lsb-release procps sudo \
    && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && WAZUH_MANAGER="wazuh.manager" WAZUH_AGENT_NAME="web01-live" apt-get install -y wazuh-agent=${WAZUH_VERSION} \
    && rm -rf /var/lib/apt/lists/*
# a deploy account with a weak password (the vulnerability this lab is about)
RUN useradd -m -s /bin/bash deploy && echo 'deploy:Winter2026!' | chpasswd \
    && mkdir -p /var/www/html/uploads /run/sshd \
    && echo '<html><body>Meridian Freight</body></html>' > /var/www/html/index.html \
    && chown -R deploy:deploy /var/www/html/uploads \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?MaxAuthTries.*/MaxAuthTries 10/' /etc/ssh/sshd_config
COPY agent-lab.conf /tmp/agent-lab.conf
RUN cat /tmp/agent-lab.conf >> /var/ossec/etc/ossec.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
