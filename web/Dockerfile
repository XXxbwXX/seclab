FROM php:8.1-apache

# 1) 默认 apt 源在国内很慢，换成阿里云镜像
RUN sed -i 's|http://deb.debian.org|https://mirrors.aliyun.com|g' /etc/apt/sources.list.d/debian.sources

# 2) 官方 php 镜像只带 pdo_sqlite，连不上 MySQL。
#    先装编译扩展需要的工具链，再编译 pdo_mysql。
RUN apt-get update \
 && apt-get install -y --no-install-recommends $PHPIZE_DEPS \
 && docker-php-ext-install pdo_mysql \
 && apt-get purge -y --auto-remove $PHPIZE_DEPS \
 && rm -rf /var/lib/apt/lists/*

# 3) 编译完立刻自检：扩展没装上就让构建失败，而不是等到运行时报错
RUN php -m | grep -q pdo_mysql
