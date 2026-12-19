FROM php:8.2-apache

# Install required system packages and PHP extensions
# gd and exif: image thumbnails, orientation, and removing photo metadata
# (including GPS location) from uploads.
RUN apt-get update && apt-get install -y \
    libzip-dev \
    libjpeg62-turbo-dev \
    libpng-dev \
    libwebp-dev \
    libfreetype6-dev \
    unzip \
    zip \
    && docker-php-ext-configure gd --with-jpeg --with-webp --with-freetype \
    && docker-php-ext-install zip gd exif \
    && rm -rf /var/lib/apt/lists/*

# PHP's default 2 MB upload limit is below Starling's default of 30 MB.
RUN { \
    echo 'upload_max_filesize = 32M'; \
    echo 'post_max_size = 34M'; \
    } > /usr/local/etc/php/conf.d/starling.ini

# Enable Apache modules (e.g., mod_rewrite)
RUN a2enmod rewrite
RUN a2enmod headers

# Set working directory
WORKDIR /var/www/html

# Copy application files
COPY . /var/www/html/

RUN echo "umask 0022" >> /etc/profile

# Set proper permissions
RUN chown -R www-data:www-data /var/www/html && chmod -R 755 /var/www/html

# Expose port 80 for web traffic
EXPOSE 80

# Start Apache in the foreground
CMD ["apache2-foreground"]
