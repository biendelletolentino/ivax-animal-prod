# iVAX PHP app on Render (Apache + PHP + mysqli)
# Place this file in the project root (the folder that contains config/, .env, certs/).
FROM php:8.2-apache

# mysqli for TiDB; gd + exif for image upload/resizing; rewrite/headers for .htaccess
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpng-dev libjpeg-dev libwebp-dev libfreetype6-dev \
 && rm -rf /var/lib/apt/lists/* \
 && docker-php-ext-configure gd --with-jpeg --with-webp --with-freetype \
 && docker-php-ext-install -j"$(nproc)" mysqli gd exif \
 && a2enmod rewrite headers

# Production PHP settings: errors go to Render's logs, not to visitors' browsers
RUN mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"

# Allow larger image uploads than PHP's 2 MB default (conf.d overrides php.ini)
RUN printf 'upload_max_filesize=10M\npost_max_size=12M\nfile_uploads=On\n' > /usr/local/etc/php/conf.d/uploads.ini

# Render sends traffic to $PORT (10000 by default), so make Apache listen there
ENV PORT=10000
RUN sed -i 's/Listen 80/Listen ${PORT}/' /etc/apache2/ports.conf \
 && sed -i 's/<VirtualHost \*:80>/<VirtualHost *:${PORT}>/' /etc/apache2/sites-available/000-default.conf

# Render terminates HTTPS and forwards plain HTTP; tell PHP the request was secure
RUN printf 'SetEnvIf X-Forwarded-Proto "https" HTTPS=on\n' > /etc/apache2/conf-available/proxy-https.conf \
 && a2enconf proxy-https

# Honour .htaccess files (InfinityFree sites often rely on them)
RUN sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/AllowOverride None/AllowOverride All/' /etc/apache2/apache2.conf

COPY . /var/www/html/
RUN chown -R www-data:www-data /var/www/html

EXPOSE 10000