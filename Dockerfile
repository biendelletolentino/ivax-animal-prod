# iVAX PHP app on Render (Apache + PHP + mysqli)
# Place this file in the project root (the folder that contains config/, .env, certs/).
FROM php:8.2-apache

# mysqli for TiDB; rewrite/headers in case your .htaccess uses them
RUN docker-php-ext-install mysqli \
 && a2enmod rewrite headers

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
