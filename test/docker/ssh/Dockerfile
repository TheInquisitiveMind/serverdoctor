# Test host for T-08 (SSH transport) and T-10 (host without systemd).
# Alpine has no systemd and no journald, which is exactly the second case.
FROM alpine:3.25
RUN apk add --no-cache openssh-server \
 && adduser -D -s /bin/sh serverdoctor \
 && sed -i 's/^serverdoctor:!/serverdoctor:*/' /etc/shadow \
 && mkdir -p /etc/serverdoctor /etc/ssh/authorized_keys
COPY serverdoctor /usr/local/bin/serverdoctor
COPY config.yaml /etc/serverdoctor/config.yaml
COPY sshd_config /etc/ssh/sshd_config
COPY ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key
COPY authorized_keys /etc/ssh/authorized_keys/serverdoctor
RUN chown root:root /usr/local/bin/serverdoctor /etc/serverdoctor/config.yaml /etc/ssh/authorized_keys/serverdoctor \
 && chmod 0755 /usr/local/bin/serverdoctor \
 && chmod 0644 /etc/serverdoctor/config.yaml /etc/ssh/authorized_keys/serverdoctor \
 && chmod 0600 /etc/ssh/ssh_host_ed25519_key
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
