FROM alpine:3.20
RUN sed -i 's/dl-cdn.alpinelinux.org/mirrors.aliyun.com/' /etc/apk/repositories \
 && apk add --no-cache nmap curl netcat-openbsd bind-tools python3
CMD ["sleep", "infinity"]
