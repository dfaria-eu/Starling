FROM php:8.2-apache

# Install system libraries and PHP extensions required for media processing and archives
RUN apt-get update && apt-get install -y --no-install-recommends \
    libavif-dev \
    libjpeg62-turbo-dev \
    libpng-dev \
    libwebp-dev \
    libzip-dev \
    unzip \
    zip \
    && docker-php-ext-configure gd --with-jpeg --with-webp --with-avif \
    && docker-php-ext-install -j"$(nproc)" gd exif zip \
    && rm -rf /var/lib/apt/lists/*

# Enable Apache modules required by .htaccess routing and CORS/security headers
RUN a2enmod rewrite headers

# Match PHP upload limits with Starling's default 30 MB max_upload_mb setting
RUN printf "upload_max_filesize = 32M\npost_max_size = 36M\n" > /usr/local/etc/php/conf.d/starling-uploads.ini

WORKDIR /var/www/html
COPY . /var/www/html/

RUN mkdir -p /var/www/html/storage/db /var/www/html/storage/media /var/www/html/storage/runtime \
    && chown -R www-data:www-data /var/www/html \
    && chmod -R 755 /var/www/html

# Ensure freshly initialised named volumes are writable by Apache (www-data)
RUN printf '#!/bin/sh\nset -e\nmkdir -p /var/www/html/storage/db /var/www/html/storage/media /var/www/html/storage/runtime\nchown -R www-data:www-data /var/www/html/storage\nexec apache2-foreground\n' > /usr/local/bin/starling-entrypoint.sh \
    && chmod +x /usr/local/bin/starling-entrypoint.sh

EXPOSE 80

CMD ["/usr/local/bin/starling-entrypoint.sh"]
