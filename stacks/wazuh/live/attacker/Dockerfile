# Attacker toolbox for the live lab: hydra (password guessing), ssh/sshpass, curl.
FROM alpine:3.20
RUN apk add --no-cache hydra openssh-client sshpass curl
COPY wordlist.txt /wordlist.txt
